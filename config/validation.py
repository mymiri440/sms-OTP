"""Start-up validation of security-relevant configuration.

These are pure functions (no Django settings access) so that they are easy to
unit-test. ``config/settings.py`` calls them once, at import time, so a
misconfigured deployment fails to boot instead of running insecurely.
"""
from django.core.exceptions import ImproperlyConfigured

MIN_SECRET_LENGTH = 32
PLACEHOLDER_PREFIX = "replace-with"
SMS_PROVIDERS = frozenset({"console", "mock", "http"})
PRODUCTION_SMS_PROVIDERS = frozenset({"http"})


def validate_security_settings(
    *,
    debug: bool,
    secret_key: str,
    otp_hash_secret: str,
    allowed_hosts: list[str],
    sms_provider: str,
    sms_api_url: str,
    sms_api_key: str,
) -> None:
    """Raise ``ImproperlyConfigured`` for unsafe or incomplete configuration.

    Error messages name the offending *variable* only, never its value.
    """
    if not secret_key:
        raise ImproperlyConfigured("SECRET_KEY must not be empty.")
    if not otp_hash_secret:
        raise ImproperlyConfigured("OTP_HASH_SECRET must not be empty.")
    if secret_key == otp_hash_secret:
        raise ImproperlyConfigured(
            "OTP_HASH_SECRET must be different from SECRET_KEY."
        )

    if sms_provider not in SMS_PROVIDERS:
        raise ImproperlyConfigured(
            f"SMS_PROVIDER must be one of {sorted(SMS_PROVIDERS)}."
        )

    if not debug:
        for name, value in (
            ("SECRET_KEY", secret_key),
            ("OTP_HASH_SECRET", otp_hash_secret),
        ):
            if len(value) < MIN_SECRET_LENGTH or value.startswith(
                PLACEHOLDER_PREFIX
            ):
                raise ImproperlyConfigured(
                    f"{name} must be a securely generated secret of at least "
                    f"{MIN_SECRET_LENGTH} characters when DEBUG is off."
                )
        if not allowed_hosts:
            raise ImproperlyConfigured(
                "ALLOWED_HOSTS must be set when DEBUG is off."
            )
        if sms_provider not in PRODUCTION_SMS_PROVIDERS:
            raise ImproperlyConfigured(
                "SMS_PROVIDER must be a real provider ('http') when DEBUG is off."
            )
        if not sms_api_url.startswith("https://"):
            raise ImproperlyConfigured(
                "SMS_API_URL must be an https:// URL when DEBUG is off."
            )

    if sms_provider == "http" and not (sms_api_url and sms_api_key):
        raise ImproperlyConfigured(
            "SMS_API_URL and SMS_API_KEY are required when SMS_PROVIDER=http."
        )


def validate_otp_settings(
    *,
    length: int,
    expiration_seconds: int,
    resend_cooldown_seconds: int,
    max_attempts: int,
    max_requests_per_hour: int,
    key_version: int,
) -> None:
    """Reject nonsensical OTP tuning values."""
    if not 4 <= length <= 10:
        raise ImproperlyConfigured("OTP_LENGTH must be between 4 and 10.")
    if expiration_seconds < 1:
        raise ImproperlyConfigured("OTP_EXPIRATION_SECONDS must be >= 1.")
    if resend_cooldown_seconds < 0:
        raise ImproperlyConfigured("OTP_RESEND_COOLDOWN_SECONDS must be >= 0.")
    if max_attempts < 1:
        raise ImproperlyConfigured("OTP_MAX_ATTEMPTS must be >= 1.")
    if max_requests_per_hour < 1:
        raise ImproperlyConfigured("OTP_MAX_REQUESTS_PER_HOUR must be >= 1.")
    if key_version < 1:
        raise ImproperlyConfigured("OTP_HASH_KEY_VERSION must be >= 1.")
