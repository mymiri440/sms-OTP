import json
from datetime import timedelta
from unittest import mock

from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APITestCase
from rest_framework.throttling import SimpleRateThrottle
from django.urls import reverse

from accounts.models import OPEN_OTP_STATUSES, OTPChallenge, OTPStatus, User
from accounts.services.sms import MockSMSProvider, SMSResult
from accounts.tests.helpers import (
    OTHER_PHONE,
    TEST_PHONE,
    OTPStateMixin,
    backdate_challenges,
    last_sms_otp,
    otp_test_settings,
)
from accounts.utils.security import hash_otp
from django.conf import settings


@otp_test_settings
class RequestOTPAPITests(OTPStateMixin, APITestCase):
    url = "register"

    def post(self, phone=TEST_PHONE, name=None, **extra):
        return self.client.post(reverse(name or self.url), {"phone": phone}, **extra)

    def test_valid_phone_returns_202_and_sends_sms(self):
        response = self.post()
        self.assertEqual(response.status_code, 202)
        self.assertEqual(len(MockSMSProvider.outbox), 1)
        self.assertEqual(MockSMSProvider.outbox[0].phone, TEST_PHONE)
        self.assertEqual(response.json()["expires_in_seconds"], 120)
        self.assertEqual(response.json()["resend_after_seconds"], 60)

    def test_response_never_contains_otp(self):
        response = self.post()
        self.assertNotIn(last_sms_otp(), json.dumps(response.json()))

    def test_loosely_formatted_phone_is_normalised(self):
        self.post("+49 123 456 7890")
        self.assertEqual(OTPChallenge.objects.get().phone, TEST_PHONE)

    def test_invalid_phone_returns_400_without_sms(self):
        for bad in ("12345", "abc", "", "+0123456789"):
            with self.subTest(bad=bad):
                response = self.post(bad)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()["error"]["code"], "validation_error")
                self.assertIn("phone", response.json()["error"]["fields"])
        self.assertEqual(MockSMSProvider.outbox, [])
        self.assertFalse(OTPChallenge.objects.exists())

    def test_missing_phone_returns_400(self):
        response = self.client.post(reverse(self.url), {})
        self.assertEqual(response.status_code, 400)

    def test_stores_hmac_hash_not_plain_otp(self):
        self.post()
        otp = last_sms_otp()
        challenge = OTPChallenge.objects.get()
        self.assertNotEqual(challenge.otp_hash, otp)
        self.assertEqual(len(challenge.otp_hash), 64)
        self.assertEqual(
            challenge.otp_hash,
            hash_otp(otp, settings.OTP_HASH_SECRET, TEST_PHONE, challenge.id),
        )

    def test_challenge_is_active_with_expiry_after_provider_accepts(self):
        self.post()
        challenge = OTPChallenge.objects.get()
        self.assertEqual(challenge.status, OTPStatus.ACTIVE)
        self.assertAlmostEqual(
            (challenge.expires_at - timezone.now()).total_seconds(), 120, delta=5
        )

    def test_no_user_is_created_by_requesting_an_otp(self):
        self.post()
        self.assertFalse(User.objects.exists())

    def test_provider_failure_returns_502_and_leaves_no_active_challenge(self):
        MockSMSProvider.next_result = SMSResult(False, error_code="http_500")
        response = self.post()
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json()["error"]["code"], "sms_provider_error")
        self.assertEqual(OTPChallenge.objects.get().status, OTPStatus.FAILED)
        self.assertFalse(
            OTPChallenge.objects.filter(status__in=OPEN_OTP_STATUSES).exists()
        )

    def test_unexpected_error_returns_generic_500(self):
        MockSMSProvider.next_exception = RuntimeError("secret internal detail")
        response = self.post()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json()["error"]["code"], "server_error")
        self.assertNotIn("secret internal detail", response.content.decode())

    def test_resend_cooldown_returns_429_with_retry_after(self):
        self.assertEqual(self.post().status_code, 202)
        response = self.post()
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.json()["error"]["code"], "resend_cooldown")
        self.assertTrue(1 <= int(response["Retry-After"]) <= 60)
        self.assertEqual(len(MockSMSProvider.outbox), 1)

    def test_resend_after_cooldown_invalidates_previous_challenge(self):
        self.post()
        first_otp = last_sms_otp()
        first = OTPChallenge.objects.get()
        backdate_challenges(TEST_PHONE, 120)

        response = self.post(name="register-resend")
        self.assertEqual(response.status_code, 202)
        first.refresh_from_db()
        self.assertEqual(first.status, OTPStatus.INVALIDATED)
        self.assertEqual(
            OTPChallenge.objects.filter(status__in=OPEN_OTP_STATUSES).count(), 1
        )
        self.assertEqual(len(MockSMSProvider.outbox), 2)
        # The first code must not work any more.
        verify = self.client.post(
            reverse("register-verify"), {"phone": TEST_PHONE, "otp": first_otp}
        )
        self.assertNotEqual(verify.status_code, 201)

    def test_resend_endpoint_respects_cooldown(self):
        self.post()
        response = self.post(name="register-resend")
        self.assertEqual(response.status_code, 429)

    @override_settings(OTP_MAX_REQUESTS_PER_HOUR=2, OTP_RESEND_COOLDOWN_SECONDS=0)
    def test_hourly_limit_per_phone_returns_429(self):
        self.assertEqual(self.post().status_code, 202)
        self.assertEqual(self.post().status_code, 202)
        response = self.post()
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.json()["error"]["code"], "otp_rate_limited")
        self.assertIn("Retry-After", response)

    def test_registered_phone_gets_identical_response_and_no_sms(self):
        fresh = self.post(OTHER_PHONE).json()
        User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())
        MockSMSProvider.reset()

        response = self.post(TEST_PHONE)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json(), fresh)
        self.assertEqual(MockSMSProvider.outbox, [])
        self.assertFalse(
            OTPChallenge.objects.filter(
                phone=TEST_PHONE, status__in=OPEN_OTP_STATUSES
            ).exists()
        )

    def test_registered_phone_hits_the_same_cooldown(self):
        User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())
        self.assertEqual(self.post().status_code, 202)
        self.assertEqual(self.post().status_code, 429)

    @mock.patch.dict(SimpleRateThrottle.THROTTLE_RATES, {"otp_request_ip": "2/hour"})
    def test_ip_throttle_returns_429(self):
        phones = ["+491234567801", "+491234567802", "+491234567803"]
        statuses = [self.post(p).status_code for p in phones]
        self.assertEqual(statuses, [202, 202, 429])

    @mock.patch.dict(SimpleRateThrottle.THROTTLE_RATES, {"otp_request_ip": "2/hour"})
    def test_spoofed_x_forwarded_for_does_not_bypass_ip_throttle(self):
        statuses = [
            self.post(f"+49123456780{i}", HTTP_X_FORWARDED_FOR=f"9.9.9.{i}").status_code
            for i in range(1, 4)
        ]
        self.assertEqual(statuses, [202, 202, 429])

    @mock.patch.dict(SimpleRateThrottle.THROTTLE_RATES, {"otp_request_ip": "2/hour"})
    def test_invalid_phones_count_towards_ip_throttle(self):
        statuses = [self.post("bad").status_code for _ in range(3)]
        self.assertEqual(statuses, [400, 400, 429])

    def test_requested_ip_is_recorded(self):
        self.post()
        self.assertEqual(OTPChallenge.objects.get().requested_ip, "127.0.0.1")

    def test_garbage_authorization_header_is_ignored(self):
        response = self.post(HTTP_AUTHORIZATION="Bearer not-a-token")
        self.assertEqual(response.status_code, 202)
