import io
from contextlib import redirect_stdout
from datetime import timedelta
from unittest import mock

import requests
from django.core.exceptions import ImproperlyConfigured
from django.db import IntegrityError, transaction
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from accounts.errors import (
    CooldownActive,
    OTPUnavailable,
    RequestInProgress,
    RequestRateLimited,
    SMSDeliveryFailed,
)
from accounts.models import OTPChallenge, OTPStatus, User
from accounts.services import otp as otp_service
from accounts.services import registration, sms
from accounts.services.otp import VerificationOutcome
from accounts.services.sms import MockSMSProvider, SMSResult
from accounts.tests.helpers import (
    OTHER_PHONE,
    TEST_PHONE,
    OTPStateMixin,
    backdate_challenges,
    last_sms_otp,
    make_challenge,
    otp_test_settings,
)
from accounts.utils.security import hash_otp
from django.conf import settings


@otp_test_settings
class CreateChallengeTests(OTPStateMixin, TestCase):
    def test_stores_hash_never_the_plain_otp(self):
        issued = otp_service.create_challenge(phone=TEST_PHONE, ip="127.0.0.1")
        stored = OTPChallenge.objects.get(pk=issued.challenge.pk)
        self.assertEqual(len(issued.otp), 6)
        self.assertEqual(
            stored.otp_hash,
            hash_otp(issued.otp, settings.OTP_HASH_SECRET, TEST_PHONE, stored.id),
        )
        values = [str(getattr(stored, f.name)) for f in stored._meta.fields]
        self.assertNotIn(issued.otp, values)

    def test_new_challenge_is_pending_and_not_verifiable(self):
        issued = otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        self.assertEqual(issued.challenge.status, OTPStatus.PENDING_DELIVERY)
        with transaction.atomic():
            outcome = otp_service.check_and_consume(phone=TEST_PHONE, otp=issued.otp)
        self.assertEqual(outcome, VerificationOutcome.NOT_FOUND)

    def test_expiry_is_configured_ttl(self):
        before = timezone.now()
        issued = otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        delta = issued.challenge.expires_at - before
        self.assertAlmostEqual(delta.total_seconds(), 120, delta=5)

    def test_repr_does_not_leak_otp(self):
        issued = otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        self.assertNotIn(issued.otp, repr(issued))

    def test_cooldown_blocks_immediate_second_request(self):
        otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        with self.assertRaises(CooldownActive) as ctx:
            otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        self.assertTrue(1 <= ctx.exception.retry_after <= 60)

    def test_failed_challenge_does_not_trigger_cooldown(self):
        issued = otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        otp_service.mark_failed(issued.challenge.pk)
        otp_service.create_challenge(phone=TEST_PHONE, ip=None)  # no exception

    def test_new_request_supersedes_previous_open_challenge(self):
        first = otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        backdate_challenges(TEST_PHONE, 120)
        second = otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        first.challenge.refresh_from_db()
        self.assertEqual(first.challenge.status, OTPStatus.INVALIDATED)
        self.assertEqual(second.challenge.status, OTPStatus.PENDING_DELIVERY)

    @override_settings(OTP_MAX_REQUESTS_PER_HOUR=2, OTP_RESEND_COOLDOWN_SECONDS=0)
    def test_hourly_phone_limit(self):
        otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        with self.assertRaises(RequestRateLimited) as ctx:
            otp_service.create_challenge(phone=TEST_PHONE, ip=None)
        self.assertGreater(ctx.exception.retry_after, 0)
        # Another phone is unaffected.
        otp_service.create_challenge(phone=OTHER_PHONE, ip=None)

    def test_lost_race_on_unique_slot_becomes_request_in_progress(self):
        with mock.patch.object(OTPChallenge, "save", side_effect=IntegrityError):
            with self.assertRaises(RequestInProgress):
                otp_service.create_challenge(phone=TEST_PHONE, ip=None)


@otp_test_settings
class CheckAndConsumeTests(OTPStateMixin, TestCase):
    def check(self, otp="123456", phone=TEST_PHONE):
        with transaction.atomic():
            return otp_service.check_and_consume(phone=phone, otp=otp)

    def test_correct_otp_consumes_challenge(self):
        challenge = make_challenge()
        self.assertEqual(self.check(), VerificationOutcome.VERIFIED)
        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.CONSUMED)
        self.assertIsNotNone(challenge.consumed_at)

    def test_second_use_of_same_otp_fails(self):
        make_challenge()
        self.assertEqual(self.check(), VerificationOutcome.VERIFIED)
        self.assertEqual(self.check(), VerificationOutcome.NOT_FOUND)

    def test_wrong_otp_spends_an_attempt(self):
        challenge = make_challenge()
        self.assertEqual(self.check("000000"), VerificationOutcome.MISMATCH)
        challenge.refresh_from_db()
        self.assertEqual((challenge.attempts, challenge.status), (1, OTPStatus.ACTIVE))

    @override_settings(OTP_MAX_ATTEMPTS=3)
    def test_challenge_invalidated_when_attempts_exhausted(self):
        challenge = make_challenge()
        self.assertEqual(self.check("000001"), VerificationOutcome.MISMATCH)
        self.assertEqual(self.check("000002"), VerificationOutcome.MISMATCH)
        self.assertEqual(self.check("000003"), VerificationOutcome.TOO_MANY_ATTEMPTS)
        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.INVALIDATED)
        # The correct code no longer works.
        self.assertEqual(self.check("123456"), VerificationOutcome.NOT_FOUND)

    def test_expired_challenge_is_marked_expired(self):
        challenge = make_challenge(expires_in=-1)
        self.assertEqual(self.check(), VerificationOutcome.EXPIRED)
        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.EXPIRED)

    def test_other_phone_cannot_use_challenge(self):
        make_challenge()
        self.assertEqual(self.check(phone=OTHER_PHONE), VerificationOutcome.NOT_FOUND)

    def test_non_active_states_never_verify(self):
        for status in (OTPStatus.CONSUMED, OTPStatus.EXPIRED, OTPStatus.FAILED,
                       OTPStatus.INVALIDATED, OTPStatus.PENDING_DELIVERY,
                       OTPStatus.SUPPRESSED):
            with self.subTest(status=status):
                OTPChallenge.objects.all().delete()
                make_challenge(status=status)
                self.assertEqual(self.check(), VerificationOutcome.NOT_FOUND)

    def test_challenge_hashed_under_old_key_version_is_invalidated(self):
        challenge = make_challenge()
        with override_settings(OTP_HASH_KEY_VERSION=2):
            self.assertEqual(self.check(), VerificationOutcome.NOT_FOUND)
        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.INVALIDATED)

    def test_consume_is_conditional_exactly_once(self):
        # The SQL-level guard that makes concurrent verification safe.
        challenge = make_challenge()
        now = timezone.now()
        self.assertTrue(otp_service.consume_challenge(challenge.pk, now))
        self.assertFalse(otp_service.consume_challenge(challenge.pk, now))

    @override_settings(OTP_MAX_ATTEMPTS=2)
    def test_reserve_attempt_enforces_limit_in_the_update(self):
        challenge = make_challenge()
        self.assertTrue(otp_service.reserve_attempt(challenge.pk))
        self.assertTrue(otp_service.reserve_attempt(challenge.pk))
        self.assertFalse(otp_service.reserve_attempt(challenge.pk))


@otp_test_settings
class RegistrationServiceTests(OTPStateMixin, TestCase):
    def test_success_activates_challenge_and_sends_one_sms(self):
        result = registration.request_registration_otp(phone=TEST_PHONE, ip=None)
        challenge = OTPChallenge.objects.get(phone=TEST_PHONE)
        self.assertEqual(challenge.status, OTPStatus.ACTIVE)
        self.assertIsNotNone(challenge.sent_at)
        self.assertEqual(challenge.provider_message_id, "mock-1")
        self.assertEqual(len(MockSMSProvider.outbox), 1)
        self.assertEqual(result.expires_in_seconds, 120)
        self.assertAlmostEqual(
            (challenge.expires_at - challenge.sent_at).total_seconds(), 120, delta=1
        )

    def test_provider_rejection_leaves_no_usable_challenge(self):
        MockSMSProvider.next_result = SMSResult(False, error_code="timeout")
        with self.assertRaises(SMSDeliveryFailed):
            registration.request_registration_otp(phone=TEST_PHONE, ip=None)
        self.assertEqual(OTPChallenge.objects.get().status, OTPStatus.FAILED)
        with transaction.atomic():
            outcome = otp_service.check_and_consume(phone=TEST_PHONE, otp="123456")
        self.assertEqual(outcome, VerificationOutcome.NOT_FOUND)

    def test_unexpected_provider_exception_marks_failed_and_propagates(self):
        MockSMSProvider.next_exception = RuntimeError("boom")
        with self.assertRaises(RuntimeError):
            registration.request_registration_otp(phone=TEST_PHONE, ip=None)
        self.assertEqual(OTPChallenge.objects.get().status, OTPStatus.FAILED)

    def test_superseded_while_sending_is_reported(self):
        with mock.patch(
            "accounts.services.otp.activate_challenge", return_value=False
        ):
            with self.assertRaises(RequestInProgress):
                registration.request_registration_otp(phone=TEST_PHONE, ip=None)

    def test_registered_phone_gets_same_result_but_no_sms(self):
        User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())
        result = registration.request_registration_otp(phone=TEST_PHONE, ip=None)
        self.assertEqual(MockSMSProvider.outbox, [])
        self.assertEqual(OTPChallenge.objects.get().status, OTPStatus.SUPPRESSED)
        self.assertEqual(result.resend_after_seconds, 60)

    def test_registered_phone_is_subject_to_the_same_cooldown(self):
        User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())
        registration.request_registration_otp(phone=TEST_PHONE, ip=None)
        with self.assertRaises(CooldownActive):
            registration.request_registration_otp(phone=TEST_PHONE, ip=None)

    def test_verify_creates_user_and_tokens(self):
        make_challenge()
        result = registration.verify_registration(phone=TEST_PHONE, otp="123456")
        self.assertEqual(result.user.phone, TEST_PHONE)
        self.assertTrue(result.access and result.refresh)
        self.assertEqual(User.objects.count(), 1)

    def test_verify_with_already_registered_phone_creates_no_duplicate(self):
        User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())
        make_challenge()
        with self.assertRaises(OTPUnavailable):
            registration.verify_registration(phone=TEST_PHONE, otp="123456")
        self.assertEqual(User.objects.filter(phone=TEST_PHONE).count(), 1)

    def test_token_failure_rolls_back_user_and_consumption(self):
        challenge = make_challenge()
        with mock.patch(
            "accounts.services.registration.RefreshToken.for_user",
            side_effect=RuntimeError("token backend down"),
        ):
            with self.assertRaises(RuntimeError):
                registration.verify_registration(phone=TEST_PHONE, otp="123456")
        challenge.refresh_from_db()
        self.assertEqual(challenge.status, OTPStatus.ACTIVE)
        self.assertFalse(User.objects.exists())


class SMSProviderTests(SimpleTestCase):
    def provider(self):
        return sms.HTTPSMSProvider(
            url="https://sms.invalid/send", api_key="k", sender="App", timeout=3
        )

    def response(self, status=200, json=None, bad_json=False):
        resp = mock.Mock(status_code=status)
        if bad_json:
            resp.json.side_effect = ValueError("no json")
        else:
            resp.json.return_value = {"id": "abc"} if json is None else json
        return resp

    def send(self, **post_kwargs):
        with mock.patch("accounts.services.sms.requests.post", **post_kwargs) as post:
            result = self.provider().send(phone=TEST_PHONE, message="hello")
        return result, post

    def test_accepted_response(self):
        result, post = self.send(return_value=self.response())
        self.assertEqual(result, SMSResult(True, "abc"))
        kwargs = post.call_args.kwargs
        self.assertEqual(kwargs["timeout"], 3)
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["json"]["to"], TEST_PHONE)

    def test_timeout(self):
        result, _ = self.send(side_effect=requests.Timeout())
        self.assertEqual(result, SMSResult(False, error_code="timeout"))

    def test_connection_error(self):
        result, _ = self.send(side_effect=requests.ConnectionError())
        self.assertEqual(result.error_code, "connection_error")
        self.assertFalse(result.accepted)

    def test_http_error_status(self):
        result, _ = self.send(return_value=self.response(status=503))
        self.assertEqual(result, SMSResult(False, error_code="http_503"))

    def test_redirect_is_not_accepted(self):
        result, _ = self.send(return_value=self.response(status=302))
        self.assertFalse(result.accepted)

    def test_invalid_json_body(self):
        result, _ = self.send(return_value=self.response(bad_json=True))
        self.assertEqual(result.error_code, "invalid_response")

    def test_non_object_json_body(self):
        result, _ = self.send(return_value=self.response(json=["x"]))
        self.assertEqual(result.error_code, "invalid_response")

    def test_failure_logs_do_not_contain_message_or_key(self):
        with self.assertLogs("accounts.services.sms", level="WARNING") as logs:
            self.send(side_effect=requests.Timeout())
        output = "\n".join(logs.output)
        self.assertNotIn("hello", output)
        self.assertNotIn("Bearer", output)

    @override_settings(DEBUG=False)
    def test_console_provider_refuses_to_run_without_debug(self):
        with self.assertRaises(ImproperlyConfigured):
            sms.ConsoleSMSProvider()

    @override_settings(DEBUG=True)
    def test_console_provider_prints_in_debug(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            result = sms.ConsoleSMSProvider().send(phone=TEST_PHONE, message="code 1")
        self.assertTrue(result.accepted)
        self.assertIn("code 1", buffer.getvalue())

    @override_settings(SMS_PROVIDER="mock")
    def test_factory_selects_provider(self):
        self.assertIsInstance(sms.get_sms_provider(), MockSMSProvider)

    @override_settings(SMS_PROVIDER="carrier-pigeon")
    def test_factory_rejects_unknown_provider(self):
        with self.assertRaises(ImproperlyConfigured):
            sms.get_sms_provider()

    @override_settings(OTP_EXPIRATION_SECONDS=120)
    def test_message_contains_code_and_ttl(self):
        message = sms.build_otp_message("123456")
        self.assertIn("123456", message)
        self.assertIn("2 minutes", message)
