from unittest import mock

from django.test import SimpleTestCase

from accounts.utils.phone import InvalidPhoneNumber, normalize_phone
from accounts.utils.security import generate_otp, hash_otp, verify_otp_hash

SECRET = "unit-test-secret"
PHONE = "+491234567890"
CHALLENGE = "11111111-1111-1111-1111-111111111111"


class GenerateOTPTests(SimpleTestCase):
    def test_always_exactly_six_digits(self):
        for _ in range(500):
            otp = generate_otp(6)
            self.assertEqual(len(otp), 6)
            self.assertTrue(otp.isdigit())

    def test_leading_zeros_are_preserved(self):
        with mock.patch("accounts.utils.security.secrets.randbelow", return_value=42):
            self.assertEqual(generate_otp(6), "000042")

    def test_uses_secrets_module(self):
        with mock.patch(
            "accounts.utils.security.secrets.randbelow", return_value=7
        ) as randbelow:
            generate_otp(6)
        randbelow.assert_called_once_with(10**6)


class HashOTPTests(SimpleTestCase):
    def test_is_deterministic_hex_sha256(self):
        first = hash_otp("123456", SECRET, PHONE, CHALLENGE)
        self.assertEqual(first, hash_otp("123456", SECRET, PHONE, CHALLENGE))
        self.assertEqual(len(first), 64)
        int(first, 16)  # valid hex

    def test_does_not_contain_plain_otp_material(self):
        self.assertNotIn("123456", hash_otp("123456", SECRET, PHONE, CHALLENGE))

    def test_changes_with_phone(self):
        self.assertNotEqual(
            hash_otp("123456", SECRET, PHONE, CHALLENGE),
            hash_otp("123456", SECRET, "+447911123456", CHALLENGE),
        )

    def test_changes_with_challenge_id(self):
        self.assertNotEqual(
            hash_otp("123456", SECRET, PHONE, CHALLENGE),
            hash_otp("123456", SECRET, PHONE, "22222222-2222-2222-2222-222222222222"),
        )

    def test_changes_with_secret_and_otp(self):
        base = hash_otp("123456", SECRET, PHONE, CHALLENGE)
        self.assertNotEqual(base, hash_otp("123456", "other", PHONE, CHALLENGE))
        self.assertNotEqual(base, hash_otp("654321", SECRET, PHONE, CHALLENGE))

    def test_verify_uses_constant_time_compare(self):
        expected = hash_otp("123456", SECRET, PHONE, CHALLENGE)
        with mock.patch(
            "accounts.utils.security.hmac.compare_digest", return_value=True
        ) as compare:
            self.assertTrue(verify_otp_hash(expected, "000000", SECRET, PHONE, CHALLENGE))
        compare.assert_called_once()

    def test_verify_true_and_false(self):
        expected = hash_otp("123456", SECRET, PHONE, CHALLENGE)
        self.assertTrue(verify_otp_hash(expected, "123456", SECRET, PHONE, CHALLENGE))
        self.assertFalse(verify_otp_hash(expected, "123457", SECRET, PHONE, CHALLENGE))
        self.assertFalse(verify_otp_hash("", "123456", SECRET, PHONE, CHALLENGE))


class NormalizePhoneTests(SimpleTestCase):
    def test_accepts_and_normalises(self):
        self.assertEqual(normalize_phone("+491234567890"), "+491234567890")
        self.assertEqual(normalize_phone(" +49 (123) 456-7890 "), "+491234567890")
        self.assertEqual(normalize_phone("00491234567890"), "+491234567890")

    def test_rejects_invalid(self):
        for bad in ["", "1234567890", "+0123456789", "+12", "+49abc1234567",
                    "+" + "1" * 16, "+١٢٣٤٥٦٧٨٩٠", None, 123456789012, ["+491234567890"]]:
            with self.subTest(bad=bad), self.assertRaises(InvalidPhoneNumber):
                normalize_phone(bad)
