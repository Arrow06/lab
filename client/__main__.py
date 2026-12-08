import argparse
import os
import sys

import httpx

from .secure_client import IntegrityError, SecureChannelClient, ServerError, Session, SessionExpiredError

DEFAULT_SERVER_URL = "http://localhost:8000"
EXIT_COMMANDS = {"", "exit"}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Консольний клієнт захищеного каналу")
    parser.add_argument(
        "--server",
        default=os.environ.get("SERVER_URL", DEFAULT_SERVER_URL),
        help=f"адреса сервера (або змінна SERVER_URL), типово {DEFAULT_SERVER_URL}",
    )
    return parser.parse_args()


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
    print(f"Сервер: {args.server}")
    print("Для виходу введіть порожній рядок або exit.")
    session: Session | None = None
    with httpx.Client(base_url=args.server, timeout=10) as http:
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
                session = process_message(client, session, text)
            except ServerError as exc:
                session = None
                print(f"Помилка сервера: {exc}")
            except IntegrityError as exc:
                print(f"Порушено цілісність даних: {exc}")
            except httpx.HTTPError as exc:
                print(f"Не вдалося з'єднатися з сервером {args.server}: {exc}")
    print("До побачення!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
