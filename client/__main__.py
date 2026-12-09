import argparse
import os
import sys
from datetime import datetime

import httpx

from .oauth import ClientCredentialsAuth, OAuthError
from .secure_client import IntegrityError, SecureChannelClient, ServerError, Session, SessionExpiredError

DEFAULT_SERVER_URL = "http://localhost:8000"
DEFAULT_KEYCLOAK_URL = "http://localhost:8080"
DEFAULT_REALM = "oidc-lab"
DEFAULT_CLIENT_ID = "lab-console"
SECRET_ENV = "LAB_CONSOLE_CLIENT_SECRET"
EXIT_COMMANDS = {"", "exit"}
SESSIONS_COMMAND = "/sessions"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Консольний клієнт захищеного каналу")
    parser.add_argument(
        "--server",
        default=os.environ.get("SERVER_URL", DEFAULT_SERVER_URL),
        help=f"адреса сервера (або змінна SERVER_URL), типово {DEFAULT_SERVER_URL}",
    )
    parser.add_argument(
        "--keycloak",
        default=os.environ.get("KEYCLOAK_URL", DEFAULT_KEYCLOAK_URL),
        help=f"адреса Keycloak (або змінна KEYCLOAK_URL), типово {DEFAULT_KEYCLOAK_URL}",
    )
    parser.add_argument(
        "--realm",
        default=os.environ.get("KEYCLOAK_REALM", DEFAULT_REALM),
        help=f"realm Keycloak (або змінна KEYCLOAK_REALM), типово {DEFAULT_REALM}",
    )
    parser.add_argument(
        "--client-id",
        default=os.environ.get("LAB_CONSOLE_CLIENT_ID", DEFAULT_CLIENT_ID),
        help=f"client_id (або змінна LAB_CONSOLE_CLIENT_ID), типово {DEFAULT_CLIENT_ID}",
    )
    return parser.parse_args()


def token_url(keycloak_url: str, realm: str) -> str:
    return f"{keycloak_url.rstrip('/')}/realms/{realm}/protocol/openid-connect/token"


def show_sessions(client: SecureChannelClient) -> None:
    status_code, sessions = client.list_sessions()
    print(f"GET /api/sessions -> {status_code} OK, сесій: {len(sessions)}")
    for item in sessions:
        state = "валідна" if item["status"] == "valid" else "не валідна"
        expired_at = datetime.fromisoformat(item["expiredAt"])
        print(f"    №{item['sessionId']:<8} {state:<11} дійсна до {local_time(expired_at)}")


def local_time(value) -> str:
    return value.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def establish_session(client: SecureChannelClient) -> Session:
    rsa_id, public_key = client.get_public_key()
    print(f"[a] Отримано публічний ключ RSA з id={rsa_id}")

    aes_key = client.generate_secret_key()
    print("[b] Згенеровано секретний ключ AES-256 та вектор ініціалізації")

    session_id = client.generate_session_id()
    print(f"[c] Створено сесію №{session_id}")

    session = client.register_session(rsa_id, public_key, session_id, aes_key)
    print(f"[d] Дані сесії зашифровано публічним ключем id={rsa_id} та відправлено на сервер")
    print(f"[e] Сесію №{session.session_id} підтверджено сервером, дійсна до {local_time(session.expired_at)}")
    return session


def exchange(client: SecureChannelClient, session: Session, text: str) -> None:
    result = client.send_message(session, text)
    print(f"[f] Відправлено зашифроване повідомлення: {result.encrypted_request}")
    print(f"    SHA-256 повідомлення:  {result.request_hash}")
    print(f"[g] Отримано зашифровану відповідь:     {result.encrypted_response}")
    print(f"    SHA-256 відповіді:     {result.response_hash}")
    print(f"[h] Розшифрована відповідь: {result.response}")
    print("    Цілісність відповіді підтверджено: хеш збігається")
    print(f"    Номер сесії: {session.session_id}")


def process_message(client: SecureChannelClient, session: Session | None, text: str) -> Session:
    if session is None:
        session = establish_session(client)
    else:
        print(f"Використовується сесія №{session.session_id} (дійсна до {local_time(session.expired_at)})")
    try:
        exchange(client, session, text)
    except SessionExpiredError as exc:
        print(f"[!] Сесія №{session.session_id} недійсна ({exc}). Створюється нова сесія")
        session = establish_session(client)
        exchange(client, session, text)
    return session


def main() -> int:
    args = parse_args()
    secret = os.environ.get(SECRET_ENV)
    if not secret:
        print(f"Не задано секрет клієнта. Виконайте: read -rs {SECRET_ENV} && export {SECRET_ENV}")
        return 1
    auth = ClientCredentialsAuth(
        token_url=token_url(args.keycloak, args.realm),
        client_id=args.client_id,
        client_secret=secret,
        on_token=lambda expires_in: print(
            f"[auth] Отримано access token від Keycloak для {args.client_id} "
            f"(grant_type=client_credentials, дійсний {expires_in} с)"
        ),
    )
    print(f"Сервер: {args.server}")
    print(f"Keycloak: {args.keycloak}, realm {args.realm}, клієнт {args.client_id}")
    print(f"Команди: {SESSIONS_COMMAND} — список сесій, порожній рядок або exit — вихід.")
    session: Session | None = None
    with httpx.Client(base_url=args.server, timeout=10, auth=auth) as http:
        client = SecureChannelClient(http)
        while True:
            try:
                text = input("\nВведіть повідомлення: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if text.lower() in EXIT_COMMANDS:
                break
            try:
                if text.lower() == SESSIONS_COMMAND:
                    show_sessions(client)
                else:
                    session = process_message(client, session, text)
            except ServerError as exc:
                session = None
                print(f"Помилка сервера: {exc}")
            except IntegrityError as exc:
                print(f"Порушено цілісність даних: {exc}")
            except OAuthError as exc:
                print(f"Помилка автентифікації в Keycloak: {exc}")
            except httpx.HTTPError as exc:
                print(f"Не вдалося з'єднатися з сервером {args.server}: {exc}")
    print("До побачення!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
