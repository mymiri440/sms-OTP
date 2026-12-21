"""Shared test fixtures. No test here touches the network or real secrets."""
import re
import uuid
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.test import override_settings
from django.utils import timezone

from accounts.models import OTPChallenge, OTPStatus
from accounts.services.sms import MockSMSProvider
from accounts.utils.security import hash_otp

TEST_PHONE = "+491234567890"
OTHER_PHONE = "+447911123456"

# Pin every OTP-related setting so tests do not depend on the developer's .env.
otp_test_settings = override_settings(
    SMS_PROVIDER="mock",
    OTP_HASH_SECRET="test-only-otp-hash-secret-do-not-use-elsewhere",
    OTP_HASH_KEY_VERSION=1,
    OTP_LENGTH=6,
    OTP_EXPIRATION_SECONDS=120,
    OTP_RESEND_COOLDOWN_SECONDS=60,
    OTP_MAX_ATTEMPTS=5,
    OTP_MAX_REQUESTS_PER_HOUR=5,
)


class OTPStateMixin:
    """Resets the throttle cache and the mock SMS outbox for every test."""

    def setUp(self):
        super().setUp()
        cache.clear()
        MockSMSProvider.reset()


def last_sms_otp() -> str:
    """The six-digit code from the most recent mock SMS."""
    message = MockSMSProvider.outbox[-1].message
    return re.search(r"\b(\d{6})\b", message).group(1)


def make_challenge(
    *,
    phone: str = TEST_PHONE,
    otp: str = "123456",
    status: str = OTPStatus.ACTIVE,
    attempts: int = 0,
    expires_in: int = 120,
    **extra,
) -> OTPChallenge:
    """Insert a challenge whose hash is valid for ``otp`` (bypasses the API)."""
    challenge_id = extra.pop("id", uuid.uuid4())
    return OTPChallenge.objects.create(
        id=challenge_id,
        phone=phone,
        otp_hash=hash_otp(otp, settings.OTP_HASH_SECRET, phone, challenge_id),
        key_version=settings.OTP_HASH_KEY_VERSION,
        status=status,
        attempts=attempts,
        expires_at=timezone.now() + timedelta(seconds=expires_in),
        **extra,
    )


def backdate_challenges(phone: str, seconds: int) -> None:
    """Pretend the phone's challenges were created ``seconds`` ago."""
    OTPChallenge.objects.filter(phone=phone).update(
        created_at=timezone.now() - timedelta(seconds=seconds)
    )
