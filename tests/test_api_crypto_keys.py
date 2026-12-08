import base64

from server.main import INITIAL_RSA_KEYS


def test_server_generates_keys_on_startup(client):
    assert len(client.app.state.rsa_storage) >= INITIAL_RSA_KEYS
    for key_id in range(1, INITIAL_RSA_KEYS + 1):
        assert client.get(f"/api/crypto-keys/rsa-public-key/{key_id}").status_code == 200


def test_generate_rsa_keys_returns_new_id(client):
    first = client.post("/api/crypto-keys/generate/rsa-keys")
    second = client.post("/api/crypto-keys/generate/rsa-keys")
    assert first.status_code == 200 and second.status_code == 200
    assert isinstance(first.json()["id"], int)
    assert second.json()["id"] == first.json()["id"] + 1


def test_get_public_key_by_id(client):
    key_id = client.post("/api/crypto-keys/generate/rsa-keys").json()["id"]
    response = client.get(f"/api/crypto-keys/rsa-public-key/{key_id}")
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == key_id
    assert base64.b64decode(body["publicKey"], validate=True)


def test_get_public_key_unknown_id_returns_404(client):
    response = client.get("/api/crypto-keys/rsa-public-key/999999")
    assert response.status_code == 404
    assert "999999" in response.json()["detail"]


def test_get_public_key_non_integer_id_returns_400(client):
    response = client.get("/api/crypto-keys/rsa-public-key/abc")
    assert response.status_code == 400
