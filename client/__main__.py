import argparse
import os
import sys

import httpx

from .secure_client import SecureChannelClient, ServerError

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


def process_message(client: SecureChannelClient, text: str) -> None:
    rsa_id, public_key = client.get_public_key()
    print(f"[a] Отримано публічний ключ RSA з id={rsa_id}")

    aes_key = client.generate_secret_key()
    print("[b] Згенеровано секретний ключ AES-256 та вектор ініціалізації")

    session_id = client.generate_session_id()
    print(f"[c] Створено сесію №{session_id}")

    session = client.register_session(rsa_id, public_key, session_id, aes_key)
    print(f"[d] Дані сесії зашифровано публічним ключем id={rsa_id} та відправлено на сервер")
    print(f"[e] Сесію №{session.session_id} підтверджено сервером")

    exchange = client.send_message(session, text)
    print(f"[f] Відправлено зашифроване повідомлення: {exchange.encrypted_request}")
    print(f"[g] Отримано зашифровану відповідь:     {exchange.encrypted_response}")
    print(f"[h] Розшифрована відповідь: {exchange.response}")
    print(f"    Номер сесії: {session.session_id}")


def main() -> int:
    args = parse_args()
    print(f"Сервер: {args.server}")
    print("Для виходу введіть порожній рядок або exit.")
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
                process_message(client, text)
            except ServerError as exc:
                print(f"Помилка сервера: {exc}")
            except httpx.HTTPError as exc:
                print(f"Не вдалося з'єднатися з сервером {args.server}: {exc}")
    print("До побачення!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
