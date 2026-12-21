from django.db import IntegrityError, transaction
from django.test import TestCase
from django.utils import timezone

from accounts.models import OTPChallenge, OTPStatus, User
from accounts.tests.helpers import OTHER_PHONE, TEST_PHONE, make_challenge, otp_test_settings
from accounts.utils.phone import InvalidPhoneNumber


class UserModelTests(TestCase):
    def test_create_user_is_passwordless_and_verified(self):
        user = User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())
        self.assertFalse(user.has_usable_password())
        self.assertTrue(user.is_active)
        self.assertFalse(user.is_staff or user.is_superuser)
        self.assertIsNotNone(user.phone_verified_at)
        self.assertEqual(str(user), TEST_PHONE)

    def test_create_user_normalises_phone(self):
        user = User.objects.create_user(
            phone="+49 123 456 7890", phone_verified_at=timezone.now()
        )
        self.assertEqual(user.phone, TEST_PHONE)

    def test_create_user_requires_verification_timestamp(self):
        with self.assertRaises(ValueError):
            User.objects.create_user(phone=TEST_PHONE, phone_verified_at=None)

    def test_create_user_rejects_invalid_phone(self):
        with self.assertRaises(InvalidPhoneNumber):
            User.objects.create_user(phone="not-a-phone", phone_verified_at=timezone.now())

    def test_phone_is_unique_at_database_level(self):
        User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())
        with self.assertRaises(IntegrityError), transaction.atomic():
            User.objects.create_user(phone=TEST_PHONE, phone_verified_at=timezone.now())

    def test_active_user_without_verified_phone_is_rejected_by_database(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            User(phone=TEST_PHONE, is_active=True, phone_verified_at=None).save()

    def test_non_e164_phone_is_rejected_by_database(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            User(phone="12345", phone_verified_at=timezone.now()).save()

    def test_create_superuser(self):
        admin = User.objects.create_superuser(phone=TEST_PHONE, password="s3cret-Pass-123")
        self.assertTrue(admin.is_staff and admin.is_superuser)
        self.assertTrue(admin.check_password("s3cret-Pass-123"))
        self.assertIsNotNone(admin.phone_verified_at)


@otp_test_settings
class OTPChallengeModelTests(TestCase):
    def test_only_one_open_challenge_per_phone(self):
        make_challenge(status=OTPStatus.ACTIVE)
        for status in (OTPStatus.ACTIVE, OTPStatus.PENDING_DELIVERY):
            with self.subTest(status=status), self.assertRaises(IntegrityError), \
                    transaction.atomic():
                make_challenge(status=status)

    def test_closed_challenges_do_not_conflict(self):
        make_challenge(status=OTPStatus.ACTIVE)
        for status in (OTPStatus.CONSUMED, OTPStatus.EXPIRED, OTPStatus.FAILED,
                       OTPStatus.INVALIDATED, OTPStatus.SUPPRESSED):
            make_challenge(status=status)
        self.assertEqual(OTPChallenge.objects.count(), 6)

    def test_open_challenges_for_different_phones_coexist(self):
        make_challenge(phone=TEST_PHONE)
        make_challenge(phone=OTHER_PHONE)
        self.assertEqual(OTPChallenge.objects.count(), 2)
