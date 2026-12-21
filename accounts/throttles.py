"""Cache-based request throttles (first line of defence only).

Limits are per cache backend. With the default per-process LocMemCache every
worker counts separately and a restart clears the counters; production needs a
shared cache (set CACHE_URL). The database-backed per-phone limits and attempt
counters in ``services/otp.py`` are the authoritative controls.

Client IP comes from DRF's ``get_ident`` which honours ``NUM_PROXIES``
(``TRUSTED_PROXY_COUNT``). With the default of 0, X-Forwarded-For is ignored,
so clients cannot dodge limits by spoofing it.
"""
import hashlib
from collections.abc import Mapping

from rest_framework.throttling import SimpleRateThrottle

from accounts.utils.phone import InvalidPhoneNumber, normalize_phone


class _IPThrottle(SimpleRateThrottle):
    def get_cache_key(self, request, view):
        return self.cache_format % {
            "scope": self.scope,
            "ident": self.get_ident(request),
        }


class OTPRequestIPThrottle(_IPThrottle):
    scope = "otp_request_ip"


class OTPVerifyIPThrottle(_IPThrottle):
    scope = "otp_verify_ip"


class OTPVerifyPhoneThrottle(SimpleRateThrottle):
    """Caps verification attempts per phone across *all* its challenges.

    Complements the per-challenge attempt limit: requesting fresh codes does
    not reset this window. Requests without a valid phone are not counted here
    (the IP throttle still applies to them).
    """

    scope = "otp_verify_phone"

    def get_cache_key(self, request, view):
        data = request.data
        raw = data.get("phone") if isinstance(data, Mapping) else None
        try:
            phone = normalize_phone(raw)
        except InvalidPhoneNumber:
            return None
        digest = hashlib.sha256(phone.encode("utf-8")).hexdigest()
        return self.cache_format % {"scope": self.scope, "ident": digest}
