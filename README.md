# Phone-number registration with SMS OTP (Django REST Framework)

Backend-only API. A user registers with **only a phone number and an SMS one-time code**: no password, username or email. The `User` row is created **only after** the code is verified. JWT access/refresh tokens are issued on success.

> **Status of this code.** It was written without access to a Django installation, so the Django/DRF test suite has **not been executed** by the author. See [Verification status](#verification-status). Run `python manage.py check`, `makemigrations --check` and `test` first.

## Contents
1. [Technologies](#technologies)  2. [Setup](#setup)  3. [Configuration](#configuration)  4. [API](#api)  5. [How OTPs work](#how-otps-work)  6. [SMS providers](#sms-providers)  7. [JWT](#jwt)  8. [Rate limiting](#rate-limiting)  9. [Tests](#tests)  10. [Production checklist](#production-checklist)  11. [Known limitations](#known-limitations)

Design review of the original flowchart: [`docs/DESIGN.md`](docs/DESIGN.md).

## Technologies
Python 3.12+, Django 5.2+, Django REST Framework, `djangorestframework-simplejwt` (with token blacklist), `django-environ`, `requests`. SQLite for development; PostgreSQL via `DATABASE_URL` (no code change).

## Setup
```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env                 # then edit; see "Configuration"
python manage.py check
python manage.py makemigrations --check   # must report "No changes detected"
python manage.py migrate
python manage.py runserver
```
With `SMS_PROVIDER=console` (and `DEBUG=True`) codes are printed to the server console instead of being sent.

Optional: `python manage.py createsuperuser` (phone + password; only for Django admin access). Regular users never have a password.

## Configuration
All settings come from environment variables (`.env` in development; real environment variables win). `.env` is git-ignored; `.env.example` is committed and contains only placeholders.

Generate **each** secret separately:
```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

| Variable | Meaning |
|---|---|
| `SECRET_KEY` | Django secret (also signs JWTs). Required. |
| `OTP_HASH_SECRET` | Dedicated HMAC key for OTP hashes. Required; **must differ** from `SECRET_KEY` and the SMS key. |
| `OTP_HASH_KEY_VERSION` | Generation number of `OTP_HASH_SECRET` (see rotation). |
| `OTP_LENGTH` / `OTP_EXPIRATION_SECONDS` / `OTP_RESEND_COOLDOWN_SECONDS` / `OTP_MAX_ATTEMPTS` / `OTP_MAX_REQUESTS_PER_HOUR` | 6 / 120 / 60 / 5 / 5 |
| `OTP_REQUEST_IP_THROTTLE_RATE`, `OTP_VERIFY_IP_THROTTLE_RATE`, `OTP_VERIFY_PHONE_THROTTLE_RATE` | DRF throttle rates. |
| `TRUSTED_PROXY_COUNT` | Reverse proxies you operate in front of the app. `0` = ignore `X-Forwarded-For`. |
| `SMS_PROVIDER`, `SMS_API_URL`, `SMS_API_KEY`, `SMS_SENDER`, `SMS_TIMEOUT` | See [SMS providers](#sms-providers). |
| `JWT_ACCESS_LIFETIME_MINUTES`, `JWT_REFRESH_LIFETIME_DAYS` | 15 / 7 |
| `DATABASE_URL`, `CACHE_URL` | Empty = SQLite / in-memory cache. |

**Start-up validation** (`config/validation.py`) refuses to boot when: a secret is missing or empty; `OTP_HASH_SECRET == SECRET_KEY`; with `DEBUG` off a secret is shorter than 32 chars or still a `replace-with…` placeholder; `ALLOWED_HOSTS` is empty; the SMS provider is `console`/`mock`; the SMS URL is not `https://`; OTP tuning values are nonsensical. Error messages name the variable, never its value. There are no fallback secrets.

**Secret rotation.** Production secrets must be generated with a CSPRNG and kept in a secrets manager, never in the repository. To rotate `OTP_HASH_SECRET`: deploy the new secret **and** increment `OTP_HASH_KEY_VERSION` together. Open challenges from the old generation are invalidated on their next verification attempt (they can never match). Because codes live 120 s, the impact is that users who requested a code just before the deploy must request another one. Rotating `SECRET_KEY` invalidates all issued JWTs.

## API
Base path `/api/v1/auth/`. JSON only. Every error uses:
```json
{"error": {"code": "machine_code", "message": "Human text", "fields": {"phone": ["..."]}}}
```
(`fields` only on `validation_error`.)

### `POST /register/` and `POST /register/resend/`
Same operation (one service, one cooldown, one set of limits). Request `{"phone": "+491234567890"}` (spaces/dashes/`00` prefix are normalised to E.164).

`202 Accepted` — identical whether or not the number is already registered:
```json
{"detail": "If the number can receive messages, a verification code has been sent.",
 "expires_in_seconds": 120, "resend_after_seconds": 60}
```
| Status | `error.code` | When |
|---|---|---|
| 400 | `validation_error` | invalid phone |
| 409 | `otp_request_conflict` | concurrent request for the same phone won the race |
| 429 | `resend_cooldown` / `otp_rate_limited` / `throttled` | cooldown, hourly per-phone limit, IP throttle (`Retry-After` header) |
| 502 | `sms_provider_error` | provider rejected, timed out or answered invalidly |

### `POST /register/verify/`
Request `{"phone": "+491234567890", "otp": "123456"}`

`201 Created`:
```json
{"user": {"id": 1, "phone": "+491234567890",
          "date_joined": "2026-01-01T12:00:00Z", "phone_verified_at": "2026-01-01T12:00:00Z"},
 "tokens": {"access": "<jwt>", "refresh": "<jwt>"}}
```
| Status | `error.code` | When |
|---|---|---|
| 400 | `validation_error` | malformed phone / code |
| 400 | `invalid_otp` | wrong code (attempt counted) |
| 400 | `otp_expired_or_invalid` | no usable challenge: missing, expired, consumed, invalidated, or phone already registered (deliberately indistinguishable) |
| 429 | `too_many_attempts` | attempts exhausted; challenge invalidated |
| 429 | `throttled` | IP / phone throttle |

`409 Conflict` is intentionally **not** used for "phone already registered": it would let anyone enumerate registered numbers.

### `POST /token/refresh/`
`{"refresh": "<jwt>"}` → `200 {"access": "...", "refresh": "..."}`. Refresh tokens rotate; the previous one is blacklisted. Invalid/expired/reused → `401 token_not_valid`.

### `GET /me/`
Header `Authorization: Bearer <access>` → `200 {"id","phone","date_joined","phone_verified_at"}`; otherwise `401`.

## How OTPs work
* **Generation:** `f"{secrets.randbelow(10**6):06d}"` (CSPRNG, leading zeros kept).
* **Storage:** only `HMAC-SHA256(OTP_HASH_SECRET, "<challenge_id>:<phone>:<otp>")` is stored. The secret is never in the database. Comparison uses `hmac.compare_digest`.
* **Why HMAC, not plain SHA-256:** a six-digit code has only 10⁶ possibilities. With an unkeyed hash, anyone who obtains the database can recover every code in microseconds by hashing all 10⁶ values. With HMAC they additionally need the key, which lives outside the database. Binding the phone and a per-challenge id also means identical codes hash differently and a hash copied between rows is useless. A slow KDF (bcrypt/Argon2) would not help meaningfully: the keyspace is too small, and the key is what protects it.
* **Limitation:** HMAC protects against an attacker who has *only the database*. If the attacker also has the application server's environment (so the secret), the 10⁶ space can be brute-forced offline. Codes are short-lived (120 s) and single-use, which limits what an offline-recovered code is worth.
* **Lifecycle:** `PENDING_DELIVERY → ACTIVE → CONSUMED`, with `FAILED`, `EXPIRED`, `INVALIDATED`, and `SUPPRESSED` (request for an already-registered number; never sent). Only `ACTIVE` can be verified; every other state is terminal.
* **Policy:** a new request *supersedes* any open challenge for that phone before the new SMS is sent, so a failed send can never leave a usable code (the previous code stops working as soon as a new one is requested).
* **No transaction during HTTP:** TX-1 saves the `PENDING` row and commits; the SMS call happens with no transaction open; a conditional UPDATE then activates (or fails) the row. Trade-off: a crash between commit and send leaves a non-verifiable `PENDING` row that the next request supersedes and `purge_otp_challenges` cleans up; a user may very rarely receive a code that was superseded in a race (they just request another).
* **Verification** (one transaction with user creation and JWT issuing): lock the active row → check key version and expiry → atomically reserve an attempt → constant-time compare → conditional consume → create user inside a savepoint (`UNIQUE(phone)`). Failure bookkeeping is committed; only then is the error raised.

## SMS providers
`services/sms.py` exposes `send_otp_sms(phone, otp)`; the OTP logic never imports a provider.

| `SMS_PROVIDER` | Use |
|---|---|
| `console` | Dev only; prints the message (including the code) to stdout. Refuses to run unless `DEBUG=True`. |
| `mock` | Tests; records messages in `MockSMSProvider.outbox`. Rejected at start-up when `DEBUG` is off. |
| `http` | Generic JSON-over-HTTPS adapter. **No real provider is integrated.** |

The `http` adapter's request/response shape is a **placeholder** (`POST {"to","from","text"}`, `Bearer` token, any 2xx JSON object = accepted, optional `"id"`). To use a real provider, set `SMS_PROVIDER=http`, `SMS_API_URL`, `SMS_API_KEY`, `SMS_SENDER`, then adapt `HTTPSMSProvider.build_payload`, the `Authorization` header and `parse_response` to the provider's documentation (or add a new `SMSProvider` subclass plus one branch in `get_sms_provider`). Timeouts, connection errors, non-2xx statuses, redirects and non-JSON bodies are all returned as failures. Logs contain only short reason codes — never the code, message text, URL or key.

"Accepted" ≠ "delivered". `provider_message_id` is stored so a delivery-receipt webhook can be added later; that is out of scope.

## JWT
After successful verification the service calls `RefreshToken.for_user(user)` and returns the pair. Access tokens (15 min) authenticate requests via `JWTAuthentication` (the default DRF authenticator); inactive users are rejected. Refresh tokens (7 days) rotate and are blacklisted after use (`rest_framework_simplejwt.token_blacklist`). There is no username/password token endpoint. Registration endpoints disable authentication so a stale `Authorization` header cannot break them.

Out of scope but needed for returning users: a **login** flow (OTP for an existing phone), logout/blacklist endpoint, account deactivation/phone change.

## Rate limiting
Layered, because no single mechanism is sufficient:
1. DRF throttles (cache): per-IP on request and verify; per-phone on verify (spans challenges).
2. Database: per-phone cooldown and hourly request budget (counts failed sends too); per-challenge attempt limit enforced inside the `UPDATE`.
3. Invalid phone numbers count toward the IP throttle (throttling runs before validation).

Client IP = socket address unless `TRUSTED_PROXY_COUNT` > 0, in which case DRF takes the Nth-from-right `X-Forwarded-For` entry. Set it to the exact number of proxies you control; a wrong value either lets clients spoof their IP (too high) or lumps everyone behind your proxy into one bucket (too low). **Cache-throttle limits:** the default `LocMemCache` is per-process (N workers ⇒ N× the limit) and reset on restart; production needs a shared cache (`CACHE_URL`, e.g. Redis). Throttles also don't stop a distributed attacker using many IPs against many phones; keep the SMS-provider spend limits and alerting in place (SMS pumping is a real cost attack).

## Tests
```bash
python manage.py test accounts            # SQLite
DATABASE_URL=postgres://... python manage.py test accounts   # also runs concurrency tests
```
Tests never contact an SMS provider (mock provider, `requests.post` patched) and pin their own OTP settings/secret. `test_security.py` and `test_config.py` need no database.

**PostgreSQL-only tests:** `ConcurrencyTests` in `test_otp_verification_api.py` (8 parallel verifications → exactly one success; parallel wrong guesses never exceed the limit; simultaneous requests → one open challenge). They are skipped on SQLite, which serialises writers and cannot exercise row-level locking. On SQLite the same guarantees are covered deterministically at the SQL level (`consume_challenge` / `reserve_attempt` conditional updates).

Run `python manage.py purge_otp_challenges` periodically (cron) to expire stale rows and delete old ones (default 7 days).

## Production checklist
* `DEBUG=False`, real `ALLOWED_HOSTS`, HTTPS everywhere (`SECURE_SSL_REDIRECT`, `SECURE_HSTS_SECONDS`), secrets from a secrets manager.
* Use PostgreSQL (`DATABASE_URL`) and a shared cache (`CACHE_URL`).
* Set `TRUSTED_PROXY_COUNT` correctly; make sure the proxy overwrites client-supplied `X-Forwarded-For`.
* Real provider configured; provider-side spend caps and geo permissions.
* Consider sending SMS from a background worker so the response time no longer differs between registered and unregistered numbers.
* Run `check --deploy`, back up the DB, schedule `purge_otp_challenges`, monitor 429/502 rates.
* Remove `django.contrib.admin` and related apps/URL if you do not need operator access.

## Known limitations
* Phone validation is format-only (E.164 regex). Use the `phonenumbers` package for per-country rules and line-type checks.
* Anti-enumeration is best-effort: registered numbers get the same responses and limits, but the missing SMS call leaves a small timing difference; a provider outage (`502`) is only observable for unregistered numbers.
* Mid-flight race: if a second request supersedes a challenge while its SMS is being sent, the first code is dead (the client receives `409`).
* Secret rotation invalidates in-flight codes rather than supporting two keys at once.

## Project layout
```
config/            settings.py (env-driven), validation.py (start-up checks), urls.py
accounts/
  models.py        User (phone-based), OTPChallenge (state machine + constraints)
  managers.py      UserManager
  serializers.py   input validation / output shape
  views.py         thin HTTP layer
  throttles.py     cache-based throttles
  errors.py        domain errors (code + HTTP status)
  exception_handler.py   single error envelope
  services/
    otp.py         issue / activate / verify challenges (the concurrency-critical code)
    registration.py   use cases: request_registration_otp, verify_registration
    sms.py         provider interface + console/mock/http adapters
  utils/security.py   generate_otp, hash_otp, verify_otp_hash
  utils/phone.py      E.164 normalisation
  management/commands/purge_otp_challenges.py
  tests/
```
`permissions.py` from the suggested layout was intentionally omitted: the only protected endpoint needs just DRF's `IsAuthenticated`.

## Verification status
See the notes delivered with this project: pure-Python parts (hashing, OTP generation, phone normalisation, settings validation) were executed; everything that needs Django/DRF/Simple JWT or a database was only syntax-checked and reviewed.
