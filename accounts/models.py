import uuid

from django.contrib.auth.models import AbstractBaseUser, PermissionsMixin
from django.db import models
from django.utils import timezone

from accounts.managers import UserManager
from accounts.utils.phone import E164_REGEX


class User(AbstractBaseUser, PermissionsMixin):
    """A phone-number account. Created only after successful OTP verification.

    ``AbstractBaseUser`` contributes a ``password`` column; for regular users
    it always holds an unusable-password marker (see ``UserManager``). Only
    admin-site superusers may have a real password.
    """

    phone = models.CharField(max_length=16, unique=True)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    date_joined = models.DateTimeField(default=timezone.now)
    phone_verified_at = models.DateTimeField(null=True, blank=True)

    objects = UserManager()

    USERNAME_FIELD = "phone"
    REQUIRED_FIELDS: list[str] = []

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(is_active=False)
                | models.Q(phone_verified_at__isnull=False),
                name="active_user_requires_verified_phone",
            ),
            models.CheckConstraint(
                condition=models.Q(phone__regex=E164_REGEX),
                name="user_phone_is_e164",
            ),
        ]

    def __str__(self) -> str:
        return self.phone


class OTPStatus(models.TextChoices):
    PENDING_DELIVERY = "pending_delivery", "Pending delivery"
    ACTIVE = "active", "Active"
    CONSUMED = "consumed", "Consumed"
    EXPIRED = "expired", "Expired"
    FAILED = "failed", "Failed"
    INVALIDATED = "invalidated", "Invalidated"
    SUPPRESSED = "suppressed", "Suppressed"


# A phone may have at most one challenge in one of these states at a time.
OPEN_OTP_STATUSES = [OTPStatus.PENDING_DELIVERY, OTPStatus.ACTIVE]


class OTPChallenge(models.Model):
    """One issued OTP and its state machine.

    PENDING_DELIVERY -> ACTIVE        provider accepted the SMS request
    PENDING_DELIVERY -> FAILED        provider rejected / error / crash cleanup
    ACTIVE           -> CONSUMED      verified successfully (exactly once)
    ACTIVE           -> EXPIRED       verification attempted after expires_at
    ACTIVE|PENDING   -> INVALIDATED   superseded, attempts exhausted, key rotated
    (SUPPRESSED)                      request for an already-registered phone:
                                      recorded for rate limiting, never sent.

    Only ACTIVE challenges can be verified. Every other state is terminal.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    phone = models.CharField(max_length=16)
    # HMAC-SHA256 hex digest; the plain OTP is never stored.
    otp_hash = models.CharField(max_length=64)
    # Which OTP_HASH_SECRET generation produced ``otp_hash`` (rotation support).
    key_version = models.PositiveSmallIntegerField()
    status = models.CharField(
        max_length=20, choices=OTPStatus.choices, default=OTPStatus.PENDING_DELIVERY
    )
    attempts = models.PositiveSmallIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    sent_at = models.DateTimeField(null=True, blank=True)
    consumed_at = models.DateTimeField(null=True, blank=True)
    requested_ip = models.GenericIPAddressField(null=True, blank=True)
    # Provider's reference for the accepted request. Acceptance is NOT
    # delivery; a delivery callback (if any) would be recorded separately.
    provider_message_id = models.CharField(max_length=128, blank=True)

    class Meta:
        indexes = [
            models.Index(fields=["phone", "created_at"], name="otp_phone_created_idx"),
            models.Index(fields=["status", "expires_at"], name="otp_status_expires_idx"),
        ]
        constraints = [
            # Partial unique index (SQLite and PostgreSQL): at most one open
            # challenge per phone. This is what makes concurrent requests safe.
            models.UniqueConstraint(
                fields=["phone"],
                condition=models.Q(status__in=OPEN_OTP_STATUSES),
                name="uniq_open_otp_challenge_per_phone",
            ),
        ]

    def __str__(self) -> str:
        return f"OTPChallenge({self.id}, {self.status})"
