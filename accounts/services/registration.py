"""Registration use cases: request/resend a code, verify it and create the user.

Orchestrates ``otp`` (challenge state), ``sms`` (delivery) and the User model.
Views call only these two functions.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework_simplejwt.tokens import RefreshToken

from accounts.errors import (
    InvalidOTP,
    OTPUnavailable,
    RequestInProgress,
    SMSDeliveryFailed,
    TooManyAttempts,
)
from accounts.models import User
from accounts.services import otp as otp_service
from accounts.services import sms
from accounts.services.otp import IssuedChallenge, VerificationOutcome

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class OTPRequestResult:
    expires_in_seconds: int
    resend_after_seconds: int


@dataclass(frozen=True)
class RegistrationResult:
    user: User
    access: str = field(repr=False)
    refresh: str = field(repr=False)


def _request_result() -> OTPRequestResult:
    return OTPRequestResult(
        expires_in_seconds=settings.OTP_EXPIRATION_SECONDS,
        resend_after_seconds=settings.OTP_RESEND_COOLDOWN_SECONDS,
    )


def request_registration_otp(*, phone: str, ip: str | None) -> OTPRequestResult:
    """Issue (or re-issue) a registration code for ``phone``.

    Used by both the "register" and "resend" endpoints: they are the same
    operation under the same cooldown, limits and supersede policy.

    Already-registered phones go through the same limit checks and return the
    same result, but no SMS is sent (anti-enumeration).
    """
    if User.objects.filter(phone=phone).exists():
        otp_service.create_challenge(phone=phone, ip=ip, suppressed=True)
        return _request_result()

    issued = otp_service.create_challenge(phone=phone, ip=ip)  # committed, PENDING
    _deliver(issued)  # network call: no transaction is open here
    return _request_result()


def _deliver(issued: IssuedChallenge) -> None:
    challenge = issued.challenge
    try:
        result = sms.send_otp_sms(challenge.phone, issued.otp)
    except Exception:
        # Cleanup-and-reraise: never leave a challenge behind after a crash.
        otp_service.mark_failed(challenge.pk)
        logger.exception("Unexpected error while sending OTP %s", challenge.pk)
        raise

    if not result.accepted:
        otp_service.mark_failed(challenge.pk)
        logger.warning(
            "SMS not accepted for challenge %s (%s)", challenge.pk, result.error_code
        )
        raise SMSDeliveryFailed()

    if not otp_service.activate_challenge(
        challenge.pk, provider_message_id=result.provider_message_id
    ):
        # Superseded while the SMS was in flight; the code we sent is dead.
        logger.info("Challenge %s was superseded before activation", challenge.pk)
        raise RequestInProgress()
    logger.info("Challenge %s activated", challenge.pk)


def _create_verified_user(phone: str) -> User | None:
    """Create the user; return None if the phone is already registered."""
    try:
        with transaction.atomic():  # savepoint: a duplicate must not poison the outer txn
            return User.objects.create_user(phone=phone, phone_verified_at=timezone.now())
    except IntegrityError:
        return None


def verify_registration(*, phone: str, otp: str) -> RegistrationResult:
    """Verify the code, create the user and issue JWTs - all or nothing.

    OTP consumption, user creation and token issuing share one transaction, so
    a failure after the OTP is consumed (for example while writing the
    outstanding-token row) rolls everything back and the user can retry.
    Failed-attempt bookkeeping is NOT rolled back because bad codes are
    returned as outcomes, not raised, inside the transaction.
    """
    result: RegistrationResult | None = None
    with transaction.atomic():
        outcome = otp_service.check_and_consume(phone=phone, otp=otp)
        if outcome is VerificationOutcome.VERIFIED:
            user = _create_verified_user(phone)
            if user is None:
                outcome = VerificationOutcome.NOT_FOUND  # phone already registered
            else:
                refresh = RefreshToken.for_user(user)
                result = RegistrationResult(
                    user=user, access=str(refresh.access_token), refresh=str(refresh)
                )

    if result is not None:
        logger.info("User %s registered", result.user.pk)
        return result
    if outcome is VerificationOutcome.MISMATCH:
        raise InvalidOTP()
    if outcome is VerificationOutcome.TOO_MANY_ATTEMPTS:
        raise TooManyAttempts()
    raise OTPUnavailable()
