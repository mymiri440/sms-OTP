from django.contrib import admin

from accounts.models import OTPChallenge, User


@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    """Read-mostly: users are created only through OTP registration."""

    list_display = ("phone", "is_active", "is_staff", "phone_verified_at", "date_joined")
    list_filter = ("is_active", "is_staff")
    search_fields = ("phone",)
    ordering = ("-date_joined",)
    fields = (
        "phone",
        "is_active",
        "is_staff",
        "is_superuser",
        "groups",
        "user_permissions",
        "phone_verified_at",
        "date_joined",
        "last_login",
    )
    readonly_fields = ("phone", "phone_verified_at", "date_joined", "last_login")

    def has_add_permission(self, request):
        return False


@admin.register(OTPChallenge)
class OTPChallengeAdmin(admin.ModelAdmin):
    """Audit view. The OTP hash is not shown and nothing is editable."""

    list_display = ("id", "phone", "status", "attempts", "created_at", "expires_at")
    list_filter = ("status",)
    search_fields = ("phone",)
    exclude = ("otp_hash",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
