import ipaddress

from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import BaseThrottle
from rest_framework.views import APIView

from accounts.serializers import PhoneSerializer, UserSerializer, VerifyOTPSerializer
from accounts.services import registration
from accounts.throttles import (
    OTPRequestIPThrottle,
    OTPVerifyIPThrottle,
    OTPVerifyPhoneThrottle,
)


def get_client_ip(request) -> str | None:
    """Client IP as resolved by DRF (honours NUM_PROXIES), or None if unusable."""
    ident = BaseThrottle().get_ident(request)
    try:
        return str(ipaddress.ip_address(ident))
    except ValueError:
        return None


class RequestOTPView(APIView):
    """POST register/ and register/resend/ - issue a registration code.

    Always answers 202 with the same body whether or not the phone is already
    registered. The OTP is never part of any response.
    """

    authentication_classes: list = []
    permission_classes = [AllowAny]
    throttle_classes = [OTPRequestIPThrottle]

    def post(self, request):
        serializer = PhoneSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        result = registration.request_registration_otp(
            phone=serializer.validated_data["phone"], ip=get_client_ip(request)
        )
        return Response(
            {
                "detail": "If the number can receive messages, a verification code has been sent.",
                "expires_in_seconds": result.expires_in_seconds,
                "resend_after_seconds": result.resend_after_seconds,
            },
            status=status.HTTP_202_ACCEPTED,
        )


class VerifyOTPView(APIView):
    """POST register/verify/ - verify the code, create the user, return JWTs."""

    authentication_classes: list = []
    permission_classes = [AllowAny]
    throttle_classes = [OTPVerifyIPThrottle, OTPVerifyPhoneThrottle]

    def post(self, request):
        serializer = VerifyOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        result = registration.verify_registration(
            phone=serializer.validated_data["phone"],
            otp=serializer.validated_data["otp"],
        )
        return Response(
            {
                "user": UserSerializer(result.user).data,
                "tokens": {"access": result.access, "refresh": result.refresh},
            },
            status=status.HTTP_201_CREATED,
        )


class MeView(APIView):
    """GET me/ - the authenticated user (JWT access token required)."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserSerializer(request.user).data)
