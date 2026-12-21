from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    # Django's built-in admin (no custom UI). Remove it, together with the
    # admin/sessions/messages apps, if you do not need operator access.
    path("admin/", admin.site.urls),
    path("api/v1/auth/", include("accounts.urls")),
]
