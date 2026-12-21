"""Domain errors raised by the service layer.

They carry a stable machine-readable ``code`` and the HTTP status the API
layer should use. ``accounts.exception_handler`` turns them into responses, so
services and views never build error responses by hand.
"""


class ServiceError(Exception):
    """Base class for expected, client-visible failures."""

    code = "error"
    message = "The request could not be completed."
    http_status = 400

    def __init__(self, message: str | None = None, *, retry_after: int | None = None):
        super().__init__(message or self.message)
        self.message = message or self.message
        self.retry_after = retry_after


class CooldownActive(ServiceError):
    code = "resend_cooldown"
    message = "Please wait before requesting another code."
    http_status = 429


class RequestRateLimited(ServiceError):
    code = "otp_rate_limited"
    message = "Too many code requests. Please try again later."
    http_status = 429


class RequestInProgress(ServiceError):
    code = "otp_request_conflict"
    message = "Another code request for this number is in progress. Try again."
    http_status = 409


class SMSDeliveryFailed(ServiceError):
    code = "sms_provider_error"
    message = "The verification code could not be sent. Please try again."
    http_status = 502


class InvalidOTP(ServiceError):
    code = "invalid_otp"
    message = "The verification code is incorrect."
    http_status = 400


class OTPUnavailable(ServiceError):
    """No usable challenge: missing, expired, consumed or invalidated.

    Deliberately one generic error so the API does not reveal which of these
    states a phone number is in.
    """

    code = "otp_expired_or_invalid"
    message = "The verification code is invalid or has expired."
    http_status = 400


class TooManyAttempts(ServiceError):
    code = "too_many_attempts"
    message = "Too many incorrect attempts. Request a new code."
    http_status = 429
