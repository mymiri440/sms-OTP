"""OTP challenge lifecycle: issue, activate, fail, verify.

Concurrency model (works on SQLite and PostgreSQL)
--------------------------------------------------
Correctness never depends on a *read* being current. Every state change is a
conditional ``UPDATE ... WHERE status = <expected>`` whose affected-row count
says whether this caller won. On PostgreSQL ``SELECT ... FOR UPDATE``
additionally serialises concurrent verifiers; SQLite ignores it (the database
is configured with ``BEGIN IMMEDIATE`` so writers queue instead).

The one-open-challenge-per-phone invariant is a partial unique index, so two
simultaneous requests for the same phone cannot both create a challenge.
"""
from __future__ import annotations

import enum
import logging
import math
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import F
from django.utils import timezone

from accounts.errors import CooldownActive, RequestInProgress, RequestRateLimited
from accounts.models import OPEN_OTP_STATUSES, OTPChallenge, OTPStatus
from accounts.utils.security import generate_otp, hash_otp, verify_otp_hash

logger = logging.getLogger(__name__)

RATE_LIMIT_WINDOW = timedelta(hours=1)


@dataclass(frozen=True)
class IssuedChallenge:
    """A saved challenge plus the plain OTP, which exists only in memory."""

    challenge: OTPChallenge
    otp: str = field(repr=False)  # keep the OTP out of reprs and tracebacks


class VerificationOutcome(enum.Enum):
    VERIFIED = "verified"
    NOT_FOUND = "not_found"  # no active challenge (or unusable one)
    EXPIRED = "expired"
    MISMATCH = "mismatch"
    TOO_MANY_ATTEMPTS = "too_many_attempts"


# --------------------------------------------------------------------------
# Issuing
# --------------------------------------------------------------------------
def _seconds_until(delta: timedelta) -> int:
    return max(1, math.ceil(delta.total_seconds()))


def _enforce_request_limits(phone: str, now: datetime) -> None:
    """Raise if the phone is in cooldown or over its hourly request budget."""
    recent = OTPChallenge.objects.filter(
        phone=phone, created_at__gte=now - RATE_LIMIT_WINDOW
    )

    # Cooldown is measured from the latest request that did not fail at the
    # provider, so a failed send can be retried immediately. Suppressed
    # (already-registered) requests count, which keeps responses identical.
    latest = (
        recent.exclude(status=OTPStatus.FAILED)
        .order_by("-created_at")
        .values_list("created_at", flat=True)
        .first()
    )
    if latest is not None:
        remaining = latest + timedelta(seconds=settings.OTP_RESEND_COOLDOWN_SECONDS) - now
        if remaining > timedelta(0):
            raise CooldownActive(retry_after=_seconds_until(remaining))

    # Failed sends still count: each one costs an SMS attempt.
    if recent.count() >= settings.OTP_MAX_REQUESTS_PER_HOUR:
        oldest = recent.order_by("created_at").values_list("created_at", flat=True).first()
        raise RequestRateLimited(
            retry_after=_seconds_until(oldest + RATE_LIMIT_WINDOW - now)
        )


def create_challenge(
    *, phone: str, ip: str | None, suppressed: bool = False
) -> IssuedChallenge:
    """Create a new challenge in a short transaction (no network I/O inside).

    Policy: a new request *supersedes* any open challenge for the phone, even
    if the new SMS later fails. That guarantees a failed send never leaves a
    usable code behind, at the price that the previous code stops working as
    soon as a new one is requested.

    ``suppressed=True`` records the request without making it deliverable; it
    is used for already-registered phones so limits behave identically.
    """
    now = timezone.now()
    challenge_id = uuid.uuid4()
    otp = generate_otp(settings.OTP_LENGTH)
    challenge = OTPChallenge(
        id=challenge_id,
        phone=phone,
        otp_hash=hash_otp(otp, settings.OTP_HASH_SECRET, phone, challenge_id),
        key_version=settings.OTP_HASH_KEY_VERSION,
        status=OTPStatus.SUPPRESSED if suppressed else OTPStatus.PENDING_DELIVERY,
        expires_at=now + timedelta(seconds=settings.OTP_EXPIRATION_SECONDS),
        requested_ip=ip,
    )
    try:
        with transaction.atomic():
            _enforce_request_limits(phone, now)
            OTPChallenge.objects.filter(
                phone=phone, status__in=OPEN_OTP_STATUSES
            ).update(status=OTPStatus.INVALIDATED)
            challenge.save(force_insert=True)
    except IntegrityError as exc:
        # Lost a race: a concurrent request inserted the open challenge first.
        logger.info("Concurrent OTP request lost the race for the open slot")
        raise RequestInProgress() from exc
    logger.info("OTP challenge %s created (status=%s)", challenge.id, challenge.status)
    return IssuedChallenge(challenge=challenge, otp=otp)


def activate_challenge(challenge_id: uuid.UUID, *, provider_message_id: str) -> bool:
    """PENDING_DELIVERY -> ACTIVE once the provider accepted the SMS.

    The expiry clock starts now, so provider latency does not eat the user's
    time. Returns False if the challenge was superseded in the meantime.
    """
    now = timezone.now()
    updated = OTPChallenge.objects.filter(
        pk=challenge_id, status=OTPStatus.PENDING_DELIVERY
    ).update(
        status=OTPStatus.ACTIVE,
        sent_at=now,
        expires_at=now + timedelta(seconds=settings.OTP_EXPIRATION_SECONDS),
        provider_message_id=provider_message_id,
    )
    return updated == 1


def mark_failed(challenge_id: uuid.UUID) -> None:
    """PENDING_DELIVERY -> FAILED (provider error or unexpected exception)."""
    OTPChallenge.objects.filter(
        pk=challenge_id, status=OTPStatus.PENDING_DELIVERY
    ).update(status=OTPStatus.FAILED)


# --------------------------------------------------------------------------
# Verifying
# --------------------------------------------------------------------------
def _transition(pk: uuid.UUID, to_status: str, *, from_status: str = OTPStatus.ACTIVE) -> int:
    return OTPChallenge.objects.filter(pk=pk, status=from_status).update(status=to_status)


def reserve_attempt(challenge_id: uuid.UUID) -> bool:
    """Atomically spend one verification attempt.

    The ``attempts < max`` guard lives in the UPDATE itself, so parallel
    guesses cannot exceed the limit even without row locks.
    """
    return (
        OTPChallenge.objects.filter(
            pk=challenge_id,
            status=OTPStatus.ACTIVE,
            attempts__lt=settings.OTP_MAX_ATTEMPTS,
        ).update(attempts=F("attempts") + 1)
        == 1
    )


def consume_challenge(challenge_id: uuid.UUID, now: datetime) -> bool:
    """ACTIVE -> CONSUMED. Exactly one caller can ever get True."""
    return (
        OTPChallenge.objects.filter(
            pk=challenge_id, status=OTPStatus.ACTIVE, expires_at__gt=now
        ).update(status=OTPStatus.CONSUMED, consumed_at=now)
        == 1
    )


def check_and_consume(*, phone: str, otp: str) -> VerificationOutcome:
    """Check ``otp`` against the phone's active challenge; consume on success.

    MUST run inside ``transaction.atomic()`` (the caller also creates the user
    in that transaction). It never raises for bad codes: it *returns* the
    outcome so the transaction commits and failure bookkeeping (attempt
    counters, expiry, invalidation) is persisted instead of rolled back.
    """
    now = timezone.now()
    challenge = (
        OTPChallenge.objects.select_for_update()
        .filter(phone=phone, status=OTPStatus.ACTIVE)
        .order_by("-created_at")
        .first()
    )
    if challenge is None:
        return VerificationOutcome.NOT_FOUND

    if challenge.key_version != settings.OTP_HASH_KEY_VERSION:
        # Hashed under a rotated-out secret: it can never verify.
        _transition(challenge.pk, OTPStatus.INVALIDATED)
        return VerificationOutcome.NOT_FOUND

    if challenge.expires_at <= now:
        _transition(challenge.pk, OTPStatus.EXPIRED)
        return VerificationOutcome.EXPIRED

    if not reserve_attempt(challenge.pk):
        _transition(challenge.pk, OTPStatus.INVALIDATED)
        return VerificationOutcome.TOO_MANY_ATTEMPTS
    attempts_used = challenge.attempts + 1

    if verify_otp_hash(
        challenge.otp_hash, otp, settings.OTP_HASH_SECRET, phone, challenge.id
    ):
        if consume_challenge(challenge.pk, now):
            return VerificationOutcome.VERIFIED
        return VerificationOutcome.NOT_FOUND  # lost a race for consumption

    if attempts_used >= settings.OTP_MAX_ATTEMPTS:
        _transition(challenge.pk, OTPStatus.INVALIDATED)
        return VerificationOutcome.TOO_MANY_ATTEMPTS
    return VerificationOutcome.MISMATCH
