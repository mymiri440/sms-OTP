# Design review: findings on the original flowchart and the corrected flow

## Problems found in the original flowchart

| # | Problem | Fix applied |
|---|---------|-------------|
| 1 | "Phone already registered -> generic response" skips the cooldown/limit checks, so the *absence* of a cooldown (or a 429) reveals whether a number is registered. | Registered phones run through the same limit checks and record a `SUPPRESSED` challenge (never sent, never verifiable). Responses are identical. A residual timing difference remains (no SMS call); see README, "Known limitations". |
| 2 | Cooldown and rate-limit checks are read-then-write: two simultaneous requests both pass. | A partial unique index (`one open challenge per phone`) makes the second insert fail; the loser gets `409 otp_request_conflict`. |
| 3 | "Invalidate previous challenge" and "save new challenge" are not stated to be one atomic step. | Both happen in one short transaction, together with the limit checks. |
| 4 | Verification compares the hash *before* locking, and increments attempts *after* a mismatch. Parallel guesses can exceed the attempt limit. | The attempt is *reserved* by `UPDATE ... SET attempts = attempts + 1 WHERE attempts < max AND status = 'active'` before the comparison. The limit is enforced by the database, not by a stale read. `SELECT ... FOR UPDATE` additionally serialises verifiers on PostgreSQL. |
| 5 | Failed attempts, expiry and invalidation are drawn as "return error", which in a naive implementation (raise inside `atomic()`) **rolls back** the bookkeeping. | Bad codes are *returned as outcomes* inside the transaction, which commits; the exception is raised afterwards. |
| 6 | "Mark consumed" is unconditional. | `UPDATE ... WHERE status='active' AND expires_at > now`; exactly one caller sees one affected row. |
| 7 | A crash between "save pending" and "send SMS" leaves a `PENDING` row forever, blocking that phone's unique slot. | New requests supersede *any* open row regardless of age (so a stale `PENDING` never blocks). `purge_otp_challenges` expires/deletes leftovers. `PENDING` is never verifiable. |
| 8 | Activation after SMS acceptance is unconditional; a concurrent supersede could be overwritten. | `UPDATE ... WHERE status='pending_delivery'`; 0 rows -> `409`. |
| 9 | The expiry clock starts at creation, so slow SMS APIs eat the user's time. | `expires_at` is reset to `now + TTL` at activation. |
| 10 | Duplicate-user race (two valid flows for one phone) only handled by a pre-check. | `UNIQUE(phone)` + `IntegrityError` caught inside a savepoint; generic error, no duplicate. |
| 11 | JWT generation is shown after "create user" but failure handling is unspecified. | Tokens are generated inside the transaction; if issuing fails, the user and the consumption roll back and the client can retry. |
| 12 | Nothing about secret rotation. | `key_version` column; challenges from another generation are invalidated, never compared. |
| 13 | Invalid-phone requests are not rate limited. | The IP throttle runs before validation, so they count. |
| 14 | Resend is drawn as a separate flow. | Register and resend are the same operation (same service function, limits, policy). |

## Corrected flow

```mermaid
flowchart TD
    A([POST register/ or register/resend/]) --> B{IP throttle<br/>cache-based}
    B -- exceeded --> B1[429 + Retry-After]
    B -- ok --> C{valid E.164 phone?}
    C -- no --> C1[400 validation_error]
    C -- yes --> D{phone already registered?}

    D -- yes --> E[TX: same cooldown + hourly checks<br/>store SUPPRESSED row, NO SMS]
    E -- limit hit --> F1[429]
    E --> Z[202 identical generic response]

    D -- no --> G[TX-1 short: cooldown check, hourly limit,<br/>supersede open challenges, generate OTP + id,<br/>HMAC, INSERT PENDING_DELIVERY]
    G -- cooldown / limit --> F1
    G -- unique index violated --> F2[409 otp_request_conflict]
    G --> H[commit - no transaction open during HTTP]
    H --> I[SMS provider call with timeout]
    I -- rejected / timeout / invalid / exception --> J[PENDING -> FAILED conditional UPDATE]
    J --> J1[502 sms_provider_error]
    I -- accepted --> K[PENDING -> ACTIVE conditional UPDATE<br/>expires_at = now + TTL]
    K -- 0 rows: superseded --> F2
    K --> Z

    Z -.-> V([POST register/verify/])
    V --> V0{IP + phone throttles}
    V0 -- exceeded --> B1
    V0 -- ok --> V1{valid phone + N-digit code?}
    V1 -- no --> C1
    V1 -- yes --> T[TX-2 begin: SELECT ... FOR UPDATE active challenge]
    T --> N{found?}
    N -- no --> R1[400 generic otp_expired_or_invalid]
    N -- yes --> KV{key_version current?}
    KV -- no --> KI[INVALIDATE] --> R1
    KV -- yes --> X{expired?}
    X -- yes --> XE[ACTIVE -> EXPIRED] --> R1
    X -- no --> RA[reserve attempt:<br/>UPDATE attempts+1 WHERE attempts < max]
    RA -- 0 rows --> INV[ACTIVE -> INVALIDATED] --> R2[429 too_many_attempts]
    RA -- 1 row --> CMP{constant-time HMAC compare}
    CMP -- mismatch --> LAST{attempts used = max?}
    LAST -- yes --> INV
    LAST -- no --> R3[400 invalid_otp]
    CMP -- match --> CON[consume: UPDATE WHERE status=active AND not expired]
    CON -- 0 rows --> R1
    CON -- 1 row --> U[savepoint: INSERT user UNIQUE phone]
    U -- IntegrityError --> R1
    U -- ok --> JWT[issue JWT pair]
    JWT --> CM[commit TX-2]
    CM --> OK([201 user + tokens])
    R1 --> CMX[commit TX-2: bookkeeping persists]
    R3 --> CMX
    R2 --> CMX
```

Failure branches commit the transaction (so attempt counters and state changes persist) and only then become HTTP errors.
