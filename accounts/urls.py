from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView

from accounts.views import MeView, RequestOTPView, VerifyOTPView

urlpatterns = [
    path("register/", RequestOTPView.as_view(), name="register"),
    path("register/verify/", VerifyOTPView.as_view(), name="register-verify"),
    # Same operation as register/ by design (see RequestOTPView).
    path("register/resend/", RequestOTPView.as_view(), name="register-resend"),
    path("token/refresh/", TokenRefreshView.as_view(), name="token-refresh"),
    path("me/", MeView.as_view(), name="me"),
]
