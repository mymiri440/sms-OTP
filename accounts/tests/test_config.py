from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase

from config.validation import validate_otp_settings, validate_security_settings

STRONG_A = "a" * 40
STRONG_B = "b" * 40


def secure(**overrides):
    values = dict(
        debug=False,
        secret_key=STRONG_A,
        otp_hash_secret=STRONG_B,
        allowed_hosts=["api.example.com"],
        sms_provider="http",
        sms_api_url="https://sms.example.com/send",
        sms_api_key="key",
    )
    values.update(overrides)
    return values


class SecuritySettingsValidationTests(SimpleTestCase):
    def test_valid_production_config_passes(self):
        validate_security_settings(**secure())

    def test_same_secret_for_django_and_otp_is_rejected(self):
        with self.assertRaises(ImproperlyConfigured):
            validate_security_settings(**secure(otp_hash_secret=STRONG_A))

    def test_empty_secrets_rejected(self):
        for field in ("secret_key", "otp_hash_secret"):
            with self.subTest(field=field), self.assertRaises(ImproperlyConfigured):
                validate_security_settings(**secure(**{field: ""}))

    def test_weak_or_placeholder_secret_rejected_in_production(self):
        for value in ("short", "replace-with-" + "x" * 40):
            with self.subTest(value=value), self.assertRaises(ImproperlyConfigured):
                validate_security_settings(**secure(otp_hash_secret=value))

    def test_placeholders_tolerated_in_debug(self):
        validate_security_settings(
            **secure(
                debug=True,
                secret_key="replace-with-a",
                otp_hash_secret="replace-with-b",
                sms_provider="console",
                sms_api_url="",
                sms_api_key="",
            )
        )

    def test_console_and_mock_providers_rejected_in_production(self):
        for provider in ("console", "mock"):
            with self.subTest(provider=provider), self.assertRaises(ImproperlyConfigured):
                validate_security_settings(**secure(sms_provider=provider))

    def test_http_provider_needs_url_and_key(self):
        with self.assertRaises(ImproperlyConfigured):
            validate_security_settings(**secure(debug=True, sms_api_key=""))

    def test_production_needs_hosts_and_https(self):
        with self.assertRaises(ImproperlyConfigured):
            validate_security_settings(**secure(allowed_hosts=[]))
        with self.assertRaises(ImproperlyConfigured):
            validate_security_settings(**secure(sms_api_url="http://sms.example.com"))

    def test_unknown_provider_rejected(self):
        with self.assertRaises(ImproperlyConfigured):
            validate_security_settings(**secure(debug=True, sms_provider="nope"))

    def test_error_messages_never_contain_secret_values(self):
        try:
            validate_security_settings(**secure(otp_hash_secret=STRONG_A))
        except ImproperlyConfigured as exc:
            self.assertNotIn(STRONG_A, str(exc))


class OTPSettingsValidationTests(SimpleTestCase):
    def good(self, **overrides):
        values = dict(length=6, expiration_seconds=120, resend_cooldown_seconds=60,
                      max_attempts=5, max_requests_per_hour=5, key_version=1)
        values.update(overrides)
        return values

    def test_defaults_pass(self):
        validate_otp_settings(**self.good())

    def test_bad_values_rejected(self):
        for override in ({"length": 3}, {"length": 11}, {"expiration_seconds": 0},
                         {"resend_cooldown_seconds": -1}, {"max_attempts": 0},
                         {"max_requests_per_hour": 0}, {"key_version": 0}):
            with self.subTest(override=override), self.assertRaises(ImproperlyConfigured):
                validate_otp_settings(**self.good(**override))
