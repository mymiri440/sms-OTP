from datetime import timedelta

from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

from accounts.models import User
from accounts.tests.helpers import TEST_PHONE


class JWTAPITests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            phone=TEST_PHONE, phone_verified_at=timezone.now()
        )

    def me(self, token=None):
        headers = {"HTTP_AUTHORIZATION": f"Bearer {token}"} if token else {}
        return self.client.get(reverse("me"), **headers)

    def test_unauthenticated_request_is_401_with_error_envelope(self):
        response = self.me()
        self.assertEqual(response.status_code, 401)
        self.assertIn("code", response.json()["error"])

    def test_valid_access_token_returns_user(self):
        token = str(AccessToken.for_user(self.user))
        response = self.me(token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            set(response.json()), {"id", "phone", "date_joined", "phone_verified_at"}
        )
        self.assertEqual(response.json()["phone"], TEST_PHONE)

    def test_response_contains_no_sensitive_fields(self):
        body = self.me(str(AccessToken.for_user(self.user))).json()
        for forbidden in ("password", "is_superuser", "is_staff", "user_permissions"):
            self.assertNotIn(forbidden, body)

    def test_invalid_access_token_is_401(self):
        response = self.me("definitely.not.valid")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["error"]["code"], "token_not_valid")

    def test_expired_access_token_is_401(self):
        token = AccessToken.for_user(self.user)
        token.set_exp(
            from_time=timezone.now() - timedelta(hours=2), lifetime=timedelta(minutes=1)
        )
        response = self.me(str(token))
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["error"]["code"], "token_not_valid")

    def test_refresh_token_is_not_accepted_as_access_token(self):
        response = self.me(str(RefreshToken.for_user(self.user)))
        self.assertEqual(response.status_code, 401)

    def test_inactive_user_token_is_rejected(self):
        token = str(AccessToken.for_user(self.user))
        User.objects.filter(pk=self.user.pk).update(is_active=False)
        self.assertEqual(self.me(token).status_code, 401)

    def test_refresh_returns_new_tokens(self):
        refresh = str(RefreshToken.for_user(self.user))
        response = self.client.post(reverse("token-refresh"), {"refresh": refresh})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(self.me(body["access"]).status_code, 200)
        self.assertNotEqual(body["refresh"], refresh)  # rotation

    def test_rotated_refresh_token_cannot_be_reused(self):
        refresh = str(RefreshToken.for_user(self.user))
        first = self.client.post(reverse("token-refresh"), {"refresh": refresh})
        self.assertEqual(first.status_code, 200)
        second = self.client.post(reverse("token-refresh"), {"refresh": refresh})
        self.assertEqual(second.status_code, 401)

    def test_refresh_with_invalid_token_is_401(self):
        response = self.client.post(reverse("token-refresh"), {"refresh": "garbage"})
        self.assertEqual(response.status_code, 401)

    def test_access_token_is_not_accepted_for_refresh(self):
        access = str(AccessToken.for_user(self.user))
        response = self.client.post(reverse("token-refresh"), {"refresh": access})
        self.assertEqual(response.status_code, 401)

    def test_refresh_without_body_is_400(self):
        response = self.client.post(reverse("token-refresh"), {})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"]["code"], "validation_error")
