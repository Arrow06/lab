import base64
import json
import re
from datetime import datetime, timezone

import pytest

from client.secure_client import SecureChannelClient, ServerError, Session
from crypto_common import AesService, HashService, RsaService

rsa = RsaService()
aes = AesService()
hashes = HashService()
ANY_HASH = "0" * 64


def register(client, session_id=None, aes_key=None):
    response = client.get("/api/crypto-keys/rsa-public-key")
    rsa_id = int(response.headers["x-rsa-id"])
    aes_key = aes_key or aes.generate_secret_key()
    session_id = session_id or SecureChannelClient.generate_session_id()
    payload = json.dumps({"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv})
    response = client.post(
        "/api/sessions",
        headers={"x-rsa-id": str(rsa_id)},
        json={"encryptedData": rsa.encrypt(response.json()["publicKey"], payload)},
    )
    return response, session_id, aes_key


def test_random_public_key_has_rsa_id_header(client):
    response = client.get("/api/crypto-keys/rsa-public-key")
    assert response.status_code == 200
    rsa_id = int(response.headers["x-rsa-id"])
    assert response.json()["id"] == rsa_id
    by_id = client.get(f"/api/crypto-keys/rsa-public-key/{rsa_id}")
    assert by_id.json()["publicKey"] == response.json()["publicKey"]


def test_full_secure_channel_scenario(client):
    channel = SecureChannelClient(client)
    rsa_id, public_key = channel.get_public_key()
    aes_key = channel.generate_secret_key()
    session_id = channel.generate_session_id()

    session = channel.register_session(rsa_id, public_key, session_id, aes_key)
    assert session.session_id == session_id

    for text in ["Hello, server!", "Привіт, сервере!"]:
        exchange = channel.send_message(session, text)
        assert base64.b64decode(exchange.encrypted_request, validate=True)
        assert base64.b64decode(exchange.encrypted_response, validate=True)
        assert text not in exchange.encrypted_response
        assert exchange.request_hash == hashes.compute_hash(text)
        assert exchange.response_hash == hashes.compute_hash(exchange.response)
        assert re.fullmatch(
            re.escape(text) + r"\. Received: \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \S+",
            exchange.response,
        )


def test_create_session_returns_confirmation(client):
    response, session_id, _ = register(client)
    assert response.status_code == 201
    body = response.json()
    assert body["sessionId"] == session_id
    assert body["status"] == "confirmed"
    assert body["expiredAt"].endswith("Z")


def test_create_session_duplicate_returns_409(client):
    _, session_id, _ = register(client)
    response, _, _ = register(client, session_id=session_id)
    assert response.status_code == 409


def test_create_session_unknown_rsa_id_returns_404(client):
    response = client.post(
        "/api/sessions", headers={"x-rsa-id": "999999"}, json={"encryptedData": "AAAA"}
    )
    assert response.status_code == 404


def test_create_session_without_header_returns_400(client):
    response = client.post("/api/sessions", json={"encryptedData": "AAAA"})
    assert response.status_code == 400
    assert "x-rsa-id" in response.json()["detail"]


def test_create_session_with_wrong_key_returns_400(client):
    other_keys = rsa.generate_crypto_keys()
    payload = rsa.encrypt(other_keys.public_key, json.dumps({"sessionId": 1, "key": "a", "iv": "b"}))
    response = client.post(
        "/api/sessions", headers={"x-rsa-id": "1"}, json={"encryptedData": payload}
    )
    assert response.status_code == 400


def test_create_session_with_invalid_payload_returns_400(client):
    public_key = client.get("/api/crypto-keys/rsa-public-key/1").json()["publicKey"]
    response = client.post(
        "/api/sessions",
        headers={"x-rsa-id": "1"},
        json={"encryptedData": rsa.encrypt(public_key, "not a json")},
    )
    assert response.status_code == 400


def test_message_unknown_session_returns_404(client):
    response = client.post(
        "/api/messages", headers={"x-session-id": "1"}, json={"encryptedMessage": "AAAA", "hash": ANY_HASH}
    )
    assert response.status_code == 404


def test_message_without_header_returns_400(client):
    response = client.post("/api/messages", json={"encryptedMessage": "AAAA", "hash": ANY_HASH})
    assert response.status_code == 400


def test_message_encrypted_with_other_key_returns_400(client):
    _, session_id, _ = register(client)
    other = aes.generate_secret_key()
    response = client.post(
        "/api/messages",
        headers={"x-session-id": str(session_id)},
        json={"encryptedMessage": aes.encrypt(other, "x" * 64), "hash": hashes.compute_hash("x" * 64)},
    )
    assert response.status_code == 400
    assert "decrypted" in response.json()["detail"]


def test_client_raises_server_error_for_unknown_session(client):
    channel = SecureChannelClient(client)
    response, session_id, aes_key = register(client)
    unknown = Session(
        session_id=session_id + 1_000_000, rsa_id=1, aes_key=aes_key, expired_at=datetime.now(timezone.utc)
    )
    with pytest.raises(ServerError, match="404"):
        channel.send_message(unknown, "hi")


def send(client, session_id, encrypted_message, hash_value):
    return client.post(
        "/api/messages",
        headers={"x-session-id": str(session_id)},
        json={"encryptedMessage": encrypted_message, "hash": hash_value},
    )


def test_message_with_valid_hash_returns_reply_hash(client):
    _, session_id, aes_key = register(client)
    response = send(client, session_id, aes.encrypt(aes_key, "hello"), hashes.compute_hash("hello"))
    assert response.status_code == 200
    body = response.json()
    reply = aes.decrypt(aes_key, body["encryptedMessage"])
    assert body["hash"] == hashes.compute_hash(reply)


def test_message_with_wrong_hash_returns_400(client):
    _, session_id, aes_key = register(client)
    response = send(client, session_id, aes.encrypt(aes_key, "hello"), hashes.compute_hash("hellO"))
    assert response.status_code == 400
    assert "Integrity" in response.json()["detail"]


def test_replaced_message_fails_integrity_check(client):
    _, session_id, aes_key = register(client)
    original_hash = hashes.compute_hash("Transfer 100 UAH")
    forged = aes.encrypt(aes_key, "Transfer 900 UAH")
    response = send(client, session_id, forged, original_hash)
    assert response.status_code == 400
    assert "Integrity" in response.json()["detail"]


def test_message_without_hash_returns_400(client):
    _, session_id, aes_key = register(client)
    response = client.post(
        "/api/messages",
        headers={"x-session-id": str(session_id)},
        json={"encryptedMessage": aes.encrypt(aes_key, "hello")},
    )
    assert response.status_code == 400
    assert "hash" in response.json()["detail"]
