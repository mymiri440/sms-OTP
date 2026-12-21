import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import skipUnless

from django.db import connection
from django.test import TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase
from rest_framework.throttling import SimpleRateThrottle
from unittest import mock
from rest_framework_simplejwt.tokens import RefreshToken

from accounts.errors import ServiceError
from accounts.models import OPEN_OTP_STATUSES, OTPChallenge, OTPStatus, User
from accounts.services import registration
from accounts.services.sms import MockSMSProvider
from accounts.tests.helpers import (
    OTHER_PHONE,
    TEST_PHONE,
    OTPStateMixin,
    last_sms_otp,
    make_challenge,
    otp_test_settings,
)


@otp_test_settings
class VerifyOTPAPITests(OTPStateMixin, APITestCase):
    def verify(self, otp="123456", phone=TEST_PHONE):
        return self.client.post(reverse("register-verify"), {"phone": phone, "otp": otp})

    def error_code(self, response):
        return response.json()["error"]["code"]

    def test_correct_otp_creates_user_and_returns_tokens(self):
        challenge = make_challenge()
        response = self.verify()
        self.assertEqual(response.status_code, 201)
        body = response.json()

        user = User.objects.get(phone=TEST_PHONE)
        self.assertEqual(body["user"]["phone"], TEST_PHONE)
        self.assertEqual(body["user"]["id"], user.id)
        self.assertIsNotNone(user.phone_verified_at)
        self.assertFalse(user.has_usable_password())
        self.assertNotIn("password", body["user"])

        refresh = RefreshToken(body["tokens"]["refresh"])
        self.assertEqual(int(refresh["user_id"]), user.id)
        self.assertTrue(body["tokens"]["access"])

        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.CONSUMED)
        self.assertIsNotNone(challenge.consumed_at)

    def test_formatted_phone_matches_normalised_challenge(self):
        make_challenge()
        self.assertEqual(self.verify(phone="+49 123 456 7890").status_code, 201)

    def test_incorrect_otp_returns_400_and_counts_attempt(self):
        challenge = make_challenge()
        response = self.verify("000000")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.error_code(response), "invalid_otp")
        challenge.refresh_from_db()
        self.assertEqual(challenge.attempts, 1)
        self.assertFalse(User.objects.exists())

    def test_expired_otp_is_rejected(self):
        challenge = make_challenge(expires_in=-5)
        response = self.verify()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.error_code(response), "otp_expired_or_invalid")
        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.EXPIRED)
        self.assertFalse(User.objects.exists())

    def test_consumed_otp_is_rejected(self):
        make_challenge(status=OTPStatus.CONSUMED)
        response = self.verify()
        self.assertEqual(self.error_code(response), "otp_expired_or_invalid")

    def test_missing_challenge_gives_same_generic_error(self):
        response = self.verify()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.error_code(response), "otp_expired_or_invalid")

    @override_settings(OTP_MAX_ATTEMPTS=3)
    def test_max_attempts_invalidates_challenge(self):
        challenge = make_challenge()
        self.assertEqual(self.error_code(self.verify("000001")), "invalid_otp")
        self.assertEqual(self.error_code(self.verify("000002")), "invalid_otp")
        last = self.verify("000003")
        self.assertEqual(last.status_code, 429)
        self.assertEqual(self.error_code(last), "too_many_attempts")
        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.INVALIDATED)

        # Even the correct code is dead now.
        response = self.verify("123456")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.error_code(response), "otp_expired_or_invalid")
        self.assertFalse(User.objects.exists())

    def test_otp_cannot_be_reused(self):
        make_challenge()
        self.assertEqual(self.verify().status_code, 201)
        response = self.verify()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(User.objects.count(), 1)

    def test_otp_cannot_be_used_for_a_different_phone(self):
        make_challenge(phone=TEST_PHONE)
        response = self.verify(phone=OTHER_PHONE)
        self.assertEqual(response.status_code, 400)
        self.assertFalse(User.objects.filter(phone=OTHER_PHONE).exists())

    def test_hash_is_bound_to_challenge_id(self):
        # Copy a valid hash onto a *different* challenge: it must not verify.
        original = make_challenge(status=OTPStatus.CONSUMED)
        other = make_challenge()
        OTPChallenge.objects.filter(pk=other.pk).update(otp_hash=original.otp_hash)
        response = self.verify("123456")
        self.assertEqual(response.status_code, 400)
        self.assertFalse(User.objects.exists())

    def test_same_otp_digits_in_a_new_challenge_work_only_for_that_challenge(self):
        old = make_challenge(status=OTPStatus.INVALIDATED)
        new = make_challenge()  # same digits, different challenge id
        self.assertNotEqual(old.otp_hash, new.otp_hash)
        self.assertEqual(self.verify().status_code, 201)

    def test_existing_account_cannot_be_duplicated(self):
        User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())
        make_challenge()
        response = self.verify()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.error_code(response), "otp_expired_or_invalid")
        self.assertEqual(User.objects.filter(phone=TEST_PHONE).count(), 1)

    def test_input_validation(self):
        for payload in (
            {"phone": TEST_PHONE},
            {"otp": "123456"},
            {"phone": TEST_PHONE, "otp": "12345"},
            {"phone": TEST_PHONE, "otp": "1234567"},
            {"phone": TEST_PHONE, "otp": "12345a"},
            {"phone": "bad", "otp": "123456"},
        ):
            with self.subTest(payload=payload):
                response = self.client.post(reverse("register-verify"), payload)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(self.error_code(response), "validation_error")

    @mock.patch.dict(SimpleRateThrottle.THROTTLE_RATES, {"otp_verify_phone": "3/hour"})
    def test_per_phone_verify_throttle_spans_challenges(self):
        statuses = [self.verify("000000").status_code for _ in range(4)]
        self.assertEqual(statuses[-1], 429)

    @mock.patch.dict(SimpleRateThrottle.THROTTLE_RATES, {"otp_verify_ip": "2/hour"})
    def test_verify_ip_throttle(self):
        statuses = [
            self.verify("000000", phone=f"+49123456780{i}").status_code
            for i in range(1, 4)
        ]
        self.assertEqual(statuses[-1], 429)

    def test_full_flow_request_then_verify(self):
        self.client.post(reverse("register"), {"phone": TEST_PHONE})
        response = self.verify(last_sms_otp())
        self.assertEqual(response.status_code, 201)
        me = self.client.get(
            reverse("me"),
            HTTP_AUTHORIZATION=f"Bearer {response.json()['tokens']['access']}",
        )
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["phone"], TEST_PHONE)


# --------------------------------------------------------------------------
# Concurrency. These need a database with real row locking and concurrent
# connections (PostgreSQL). SQLite serialises writers, so a thread test there
# would not exercise the same code paths; it is skipped instead of faked.
# Run with:  DATABASE_URL=postgres://... python manage.py test accounts
# --------------------------------------------------------------------------
def _run_concurrently(workers: int, func) -> list:
    barrier = threading.Barrier(workers)

    def task(_):
        try:
            barrier.wait()
            return func()
        except ServiceError as exc:
            return exc.code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(task, range(workers)))


@skipUnless(connection.vendor == "postgresql", "requires PostgreSQL")
@otp_test_settings
class ConcurrencyTests(OTPStateMixin, TransactionTestCase):
    def test_same_otp_is_consumed_exactly_once(self):
        challenge = make_challenge()
        results = _run_concurrently(
            8,
            lambda: registration.verify_registration(phone=TEST_PHONE, otp="123456")
            and "ok",
        )
        self.assertEqual(results.count("ok"), 1)
        self.assertEqual(User.objects.filter(phone=TEST_PHONE).count(), 1)
        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.CONSUMED)

    @override_settings(OTP_MAX_ATTEMPTS=3)
    def test_parallel_wrong_guesses_cannot_exceed_attempt_limit(self):
        challenge = make_challenge()
        _run_concurrently(
            10,
            lambda: registration.verify_registration(phone=TEST_PHONE, otp="000000"),
        )
        challenge.refresh_from_db()
        self.assertLessEqual(challenge.attempts, 3)
        self.assertEqual(challenge.status, OTPStatus.INVALIDATED)

    def test_simultaneous_requests_create_one_open_challenge(self):
        results = _run_concurrently(
            6,
            lambda: registration.request_registration_otp(phone=TEST_PHONE, ip=None)
            and "ok",
        )
        self.assertEqual(results.count("ok"), 1)
        self.assertEqual(
            OTPChallenge.objects.filter(
                phone=TEST_PHONE, status__in=OPEN_OTP_STATUSES
            ).count(),
            1,
        )
        self.assertEqual(len(MockSMSProvider.outbox), 1)
