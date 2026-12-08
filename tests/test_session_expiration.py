from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from client.__main__ import process_message
from client.secure_client import SecureChannelClient, SessionExpiredError
from server.main import create_app
from tests.oidc_stub import auth_headers, make_verifier

START = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
TTL = timedelta(minutes=1)


class FakeClock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now

    def advance(self, delta: timedelta) -> None:
        self.now += delta


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def channel(clock):
    app = create_app(
        initial_keys=1, session_expires_in=TTL, clock=clock, token_verifier=make_verifier()
    )
    with TestClient(app, headers=auth_headers()) as http:
        yield SecureChannelClient(http)


def open_session(channel):
    rsa_id, public_key = channel.get_public_key()
    return channel.register_session(
        rsa_id, public_key, channel.generate_session_id(), channel.generate_secret_key()
    )


def test_expired_at_is_creation_time_plus_ttl(channel):
    session = open_session(channel)
    assert session.expired_at == START + TTL
    assert session.expired_at.tzinfo is not None


def test_session_is_valid_before_expiration(channel, clock):
    session = open_session(channel)
    clock.advance(TTL - timedelta(seconds=1))
    assert channel.send_message(session, "still valid").response.startswith("still valid. Received:")


def test_expired_session_returns_440(channel, clock):
    session = open_session(channel)
    clock.advance(TTL + timedelta(seconds=1))
    with pytest.raises(SessionExpiredError) as error:
        channel.send_message(session, "too late")
    assert error.value.status_code == 440


def test_expired_session_stays_invalid(channel, clock):
    session = open_session(channel)
    clock.advance(TTL + timedelta(seconds=1))
    with pytest.raises(SessionExpiredError):
        channel.send_message(session, "first")
    clock.now = START
    with pytest.raises(SessionExpiredError):
        channel.send_message(session, "second")


def test_reply_time_is_utc(channel, clock):
    session = open_session(channel)
    assert channel.send_message(session, "hi").response == "hi. Received: 2026-12-08 12:00:00 UTC"


def test_client_creates_new_session_after_440(channel, clock, capsys):
    first = process_message(channel, None, "one")
    assert process_message(channel, first, "two").session_id == first.session_id
    clock.advance(TTL + timedelta(seconds=1))
    second = process_message(channel, first, "three")
    assert second.session_id != first.session_id
    output = capsys.readouterr().out
    assert "440" in output
    assert "three. Received:" in output


def list_sessions(channel):
    response = channel._http.get("/api/sessions")
    assert response.status_code == 200
    return {item["sessionId"]: item for item in response.json()}


def test_sessions_list_is_empty_on_start(channel):
    assert list_sessions(channel) == {}


def test_sessions_list_shows_state_and_expiration(channel, clock):
    old = open_session(channel)
    clock.advance(TTL + timedelta(seconds=1))
    new = open_session(channel)
    sessions = list_sessions(channel)
    assert sessions[old.session_id]["status"] == "invalid"
    assert sessions[new.session_id]["status"] == "valid"
    assert sessions[new.session_id]["expiredAt"] == "2026-12-08T12:02:01Z"


def test_sessions_list_keeps_invalidated_sessions(channel, clock):
    session = open_session(channel)
    clock.advance(TTL + timedelta(seconds=1))
    with pytest.raises(SessionExpiredError):
        channel.send_message(session, "late")
    clock.now = START
    assert list_sessions(channel)[session.session_id]["status"] == "invalid"


def test_sessions_list_does_not_expose_keys(channel):
    open_session(channel)
    item = next(iter(list_sessions(channel).values()))
    assert set(item) == {"sessionId", "status", "expiredAt"}
