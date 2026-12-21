from django.conf import settings
from rest_framework import serializers

from accounts.models import User
from accounts.utils.phone import InvalidPhoneNumber, normalize_phone


class PhoneField(serializers.CharField):
    """Accepts loosely formatted input and yields normalised E.164."""

    def __init__(self, **kwargs):
        kwargs.setdefault("max_length", 32)
        super().__init__(**kwargs)

    def to_internal_value(self, data):
        value = super().to_internal_value(data)
        try:
            return normalize_phone(value)
        except InvalidPhoneNumber:
            raise serializers.ValidationError(
                "Enter a valid phone number in international format, "
                "e.g. +491234567890."
            ) from None


class PhoneSerializer(serializers.Serializer):
    phone = PhoneField()


class VerifyOTPSerializer(serializers.Serializer):
    phone = PhoneField()
    otp = serializers.CharField(max_length=32)

    def validate_otp(self, value: str) -> str:
        length = settings.OTP_LENGTH
        if not (value.isascii() and value.isdigit() and len(value) == length):
            raise serializers.ValidationError(f"Enter the {length}-digit code.")
        return value


class UserSerializer(serializers.ModelSerializer):
    """Public representation of a user. Never exposes password or permissions."""

    class Meta:
        model = User
        fields = ("id", "phone", "date_joined", "phone_verified_at")
        read_only_fields = fields
