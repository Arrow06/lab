import base64
import json
import re
from datetime import datetime, timezone

import pytest

from client.secure_client import SecureChannelClient, ServerError, Session
from crypto_common import AesService, RsaService

rsa = RsaService()
aes = AesService()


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
        "/api/messages", headers={"x-session-id": "1"}, json={"encryptedMessage": "AAAA"}
    )
    assert response.status_code == 404


def test_message_without_header_returns_400(client):
    response = client.post("/api/messages", json={"encryptedMessage": "AAAA"})
    assert response.status_code == 400


def test_message_encrypted_with_other_key_returns_400(client):
    _, session_id, _ = register(client)
    other = aes.generate_secret_key()
    response = client.post(
        "/api/messages",
        headers={"x-session-id": str(session_id)},
        json={"encryptedMessage": aes.encrypt(other, "x" * 64)},
    )
    assert response.status_code == 400


def test_client_raises_server_error_for_unknown_session(client):
    channel = SecureChannelClient(client)
    response, session_id, aes_key = register(client)
    unknown = Session(
        session_id=session_id + 1_000_000, rsa_id=1, aes_key=aes_key, expired_at=datetime.now(timezone.utc)
    )
    with pytest.raises(ServerError, match="404"):
        channel.send_message(unknown, "hi")
