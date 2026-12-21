from datetime import datetime

from django.contrib.auth.models import BaseUserManager
from django.utils import timezone

from accounts.utils.phone import normalize_phone


class UserManager(BaseUserManager):
    """Manager for the phone-number based ``User`` model."""

    use_in_migrations = True

    def _create(self, phone: str, phone_verified_at, password, **extra_fields):
        user = self.model(
            phone=normalize_phone(phone),
            phone_verified_at=phone_verified_at,
            **extra_fields,
        )
        if password:
            user.set_password(password)
        else:
            user.set_unusable_password()
        user.save(using=self._db)
        return user

    def create_user(self, phone: str, phone_verified_at: datetime, **extra_fields):
        """Create a regular, passwordless user.

        ``phone_verified_at`` is a required argument: callers must state when
        the number was verified, so an unverified account cannot be created by
        accident. The database also enforces this (see ``User.Meta``).
        """
        if phone_verified_at is None:
            raise ValueError("A user can only be created with a verified phone.")
        extra_fields.setdefault("is_staff", False)
        extra_fields.setdefault("is_superuser", False)
        return self._create(phone, phone_verified_at, None, **extra_fields)

    def create_superuser(self, phone: str, password: str | None = None, **extra_fields):
        """Create an admin-site operator (used by ``createsuperuser``).

        This is the only place a password is accepted; it exists solely so
        staff can sign in to Django's admin. Regular users never have one.
        """
        extra_fields["is_staff"] = True
        extra_fields["is_superuser"] = True
        return self._create(phone, timezone.now(), password, **extra_fields)
