# Secure Channel — лабораторні роботи №6–8

Розподілена система для обміну зашифрованими повідомленнями між клієнтами та Web API.

| Лабораторна | Що додано | Тег |
|---|---|---|
| №6 | RSA + AES, Web API на FastAPI, консольний клієнт, Docker, CI | [`lab6`](https://github.com/Arrow06/lab/tree/lab6) |
| №7 | Термін дії сесії (код 440), перевірка цілісності SHA-256, `GET /api/sessions` | [`lab7`](https://github.com/Arrow06/lab/tree/lab7) |
| №8 | Keycloak (OpenID Connect), Angular SPA, захист API Bearer-токеном, Client Credentials для консольного клієнта | [`lab8`](https://github.com/Arrow06/lab/tree/lab8) |

## Структура

```
crypto_common/   спільний пакет: RsaService, AesService, HashService
server/          Web API (FastAPI), перевірка access token, сховище в пам'яті
client/          консольний клієнт (OAuth 2.0 Client Credentials)
spa/             браузерний клієнт (Angular 21 + keycloak-js)
tests/           тести сервера та консольного клієнта (pytest)
compose.yaml     Keycloak + Web API
Dockerfile       образ Web API
```

## Криптографія

| Призначення | Алгоритм | Формат |
|---|---|---|
| Передача ключа сесії | RSA-2048, OAEP, SHA-256 | публічний ключ — DER SubjectPublicKeyInfo у base64 |
| Шифрування повідомлень | AES-256-CBC, PKCS7 | ключ 32 байти та IV 16 байтів у base64 |
| Цілісність | SHA-256 | hex, поле `hash` у тілі запиту та відповіді |

Обрано режим CBC, а не GCM: за протоколом пара ключ+IV створюється один раз на сесію і використовується для кількох повідомлень в обох напрямках. Повторне використання nonce в GCM повністю руйнує його захист, тоді як CBC з фіксованим IV лише розкриває збіг початкових блоків.

У браузері використано вбудований Web Crypto API з тими самими параметрами. Сумісність перевіряють тести `spa/src/app/crypto.spec.ts` на даних, згенерованих серверним кодом.

## Вимоги

- Docker Desktop з Docker Compose
- Python 3.11+
- Node.js 20.19+ і npm

## Запуск

### 1. Keycloak і Web API

```bash
echo 'KEYCLOAK_ADMIN_PASSWORD=<пароль адміністратора>' > .env
docker compose up -d --build
```

- Keycloak: http://localhost:8080 (користувач `admin`)
- Web API: http://localhost:8000, Swagger UI: http://localhost:8000/docs

Файл `.env` не потрапляє в репозиторій. Налаштування Keycloak зберігаються в іменованому томі `keycloak-data`.

Змінні середовища Web API (задані в `compose.yaml`):

| Змінна | Значення |
|---|---|
| `OIDC_ISSUER` | `http://localhost:8080/realms/oidc-lab` — очікуване значення `iss` |
| `OIDC_JWKS_URL` | `http://keycloak:8080/realms/oidc-lab/protocol/openid-connect/certs` — ключі realm усередині мережі Compose |
| `OIDC_AUDIENCE` | `lab-api` |
| `CORS_ORIGINS` | `http://localhost:4200` |
| `SESSION_EXPIRES_IN_MINUTES` | `1` |

### 2. Налаштування realm

В адміністративній консолі Keycloak:

1. **Create realm** → `oidc-lab`. **Realm settings → Login** → увімкнути **User registration**.
2. **Clients → Create client** `lab-spa` (OpenID Connect):

   | Параметр | Значення |
   |---|---|
   | Client authentication | Off |
   | Standard flow | On |
   | Implicit flow, Direct access grants | Off |
   | PKCE Method | S256 |
   | Valid redirect URIs | `http://localhost:4200/` |
   | Valid post logout redirect URIs | `http://localhost:4200/` |
   | Web origins | `http://localhost:4200` |

3. **Clients → Create client** `lab-console` (OpenID Connect):

   | Параметр | Значення |
   |---|---|
   | Client authentication | On |
   | Service accounts roles | On |
   | Standard flow, Implicit flow, Direct access grants | Off |
   | Credentials → Client Authenticator | Client Id and Secret |

4. Для кожного з клієнтів `lab-spa` і `lab-console`: **Client scopes → `<client>-dedicated` → Configure a new mapper → Audience**, **Included Custom Audience** = `lab-api`, **Add to access token** = On, **Add to ID token** = Off.

Перевірка: **Clients → lab-spa → Client scopes → Evaluate** — `aud` access token містить `lab-api`, `aud` ID token дорівнює `lab-spa`.

OIDC discovery: http://localhost:8080/realms/oidc-lab/.well-known/openid-configuration

### 3. Браузерний клієнт

```bash
cd spa
npm ci
npm start
```

Застосунок: http://localhost:4200. Вхід виконується через Authorization Code Flow з PKCE (S256). Сторінка `/chat` доступна лише після входу, на ній є обмін повідомленнями, список сесій і панель **HTTP-обмін із сервером**.

### 4. Консольний клієнт

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

read -rs LAB_CONSOLE_CLIENT_SECRET && export LAB_CONSOLE_CLIENT_SECRET
python -m client
```

Секрет клієнта `lab-console` (вкладка **Credentials**) передається лише через змінну середовища `LAB_CONSOLE_CLIENT_SECRET`. Клієнт отримує access token запитом `grant_type=client_credentials` з HTTP Basic, додає його до кожного запиту й оновлює після спливу строку дії.

Команди: текст — надіслати зашифроване повідомлення, `/sessions` — список сесій, порожній рядок або `exit` — вихід.

Параметри: `--server` (`SERVER_URL`), `--keycloak` (`KEYCLOAK_URL`), `--realm` (`KEYCLOAK_REALM`), `--client-id` (`LAB_CONSOLE_CLIENT_ID`).

Перевірка токена вручну (`curl` запитає секрет):

```bash
curl --user lab-console --data 'grant_type=client_credentials' \
  http://localhost:8080/realms/oidc-lab/protocol/openid-connect/token
```

## Web API

Усі маршрути вимагають заголовок `Authorization: Bearer <access_token>`. API перевіряє підпис за ключами realm (JWKS), `iss`, наявність `lab-api` в `aud`, строк дії та тип токена. Без токена, з недійсним токеном або з ID token повертається `401`.

| Метод | Маршрут | Заголовок | Призначення | Коди |
|---|---|---|---|---|
| POST | `/api/crypto-keys/generate/rsa-keys` | — | генерація пари RSA | 200, 400, 401 |
| GET | `/api/crypto-keys/rsa-public-key` | відповідь: `x-rsa-id` | публічний ключ випадкової пари | 200, 401, 404 |
| GET | `/api/crypto-keys/rsa-public-key/{id}` | — | публічний ключ за id | 200, 400, 401, 404 |
| POST | `/api/sessions` | `x-rsa-id` | реєстрація криптографічної сесії | 201, 400, 401, 404, 409 |
| GET | `/api/sessions` | — | список сесій зі станом і терміном дії | 200, 401 |
| POST | `/api/messages` | `x-session-id` | обмін зашифрованими повідомленнями | 200, 400, 401, 404, 440 |

## Тести

```bash
pytest
cd spa && npx ng test --watch=false
```

CI (GitHub Actions) запускає тести сервера, тести та збірку SPA, а також збірку Docker-образу з перевіркою, що API без токена повертає 401.
