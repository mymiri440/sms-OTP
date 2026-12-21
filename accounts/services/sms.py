"""SMS delivery layer.

The OTP logic only knows :func:`send_otp_sms`. Which provider sits behind it is
chosen by ``settings.SMS_PROVIDER``; adding a provider means adding a class
here and a branch in :func:`get_sms_provider`, nothing else.

Important: ``SMSResult.accepted`` means the provider *accepted the request*.
It does NOT mean the handset received the message. Real delivery confirmation
needs a provider delivery-receipt callback, which is out of scope here.

Security rules for this module: the plain OTP only exists inside ``message``
for the duration of the call; it is never logged, and neither are credentials.
"""
from __future__ import annotations

import logging
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

import requests
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SMSResult:
    """Outcome of handing a message to a provider."""

    accepted: bool
    provider_message_id: str = ""
    # Short non-sensitive reason code when not accepted (e.g. "timeout").
    error_code: str = ""


class SMSProvider(ABC):
    """Interface every provider adapter implements."""

    @abstractmethod
    def send(self, *, phone: str, message: str) -> SMSResult:
        """Send ``message`` to ``phone``.

        Expected failures (timeouts, HTTP errors, bad responses) must be
        returned as ``SMSResult(accepted=False, ...)``, not raised.
        """


class ConsoleSMSProvider(SMSProvider):
    """Development only: writes the message to stdout.

    Refuses to be constructed unless ``DEBUG`` is on, because it prints OTPs.
    (Start-up validation also rejects it when DEBUG is off.)
    """

    def __init__(self) -> None:
        if not settings.DEBUG:
            raise ImproperlyConfigured(
                "The console SMS provider may only be used when DEBUG is on."
            )

    def send(self, *, phone: str, message: str) -> SMSResult:
        sys.stdout.write(f"[console-sms] to={phone} message={message}\n")
        return SMSResult(accepted=True, provider_message_id="console")


@dataclass(frozen=True)
class SentSMS:
    phone: str
    message: str


class MockSMSProvider(SMSProvider):
    """Test double: records messages instead of sending them.

    State is class-level so tests can inspect it after the service layer has
    created its own provider instance. Call :meth:`reset` in ``setUp``.
    """

    outbox: ClassVar[list[SentSMS]] = []
    next_result: ClassVar[SMSResult] = SMSResult(True, "mock-1")
    next_exception: ClassVar[Exception | None] = None

    @classmethod
    def reset(cls) -> None:
        cls.outbox = []
        cls.next_result = SMSResult(True, "mock-1")
        cls.next_exception = None

    def send(self, *, phone: str, message: str) -> SMSResult:
        if self.next_exception is not None:
            raise self.next_exception
        type(self).outbox.append(SentSMS(phone=phone, message=message))
        return self.next_result


class HTTPSMSProvider(SMSProvider):
    """Generic JSON-over-HTTPS adapter. **Placeholder contract.**

    No real provider has been selected, so the request/response shapes below
    are illustrative and MUST be adapted to your provider's documentation:

    * :meth:`build_payload` - the JSON body (field names are placeholders).
    * the ``Authorization`` header scheme in :meth:`send`.
    * :meth:`parse_response` - how "accepted" and the message id are read.

    Current placeholder contract: POST JSON ``{"to", "from", "text"}`` with a
    ``Bearer`` token; any 2xx response with a JSON object body counts as
    accepted, and an optional ``"id"`` key is kept as the message reference.
    """

    def __init__(self, *, url: str, api_key: str, sender: str, timeout: float) -> None:
        self._url = url
        self._api_key = api_key
        self._sender = sender
        self._timeout = timeout

    def build_payload(self, phone: str, message: str) -> dict:
        return {"to": phone, "from": self._sender, "text": message}

    def parse_response(self, response: requests.Response) -> SMSResult:
        if not 200 <= response.status_code < 300:
            return SMSResult(False, error_code=f"http_{response.status_code}")
        try:
            body = response.json()
        except ValueError:
            return SMSResult(False, error_code="invalid_response")
        if not isinstance(body, dict):
            return SMSResult(False, error_code="invalid_response")
        return SMSResult(True, provider_message_id=str(body.get("id", ""))[:128])

    def send(self, *, phone: str, message: str) -> SMSResult:
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            response = requests.post(
                self._url,
                json=self.build_payload(phone, message),
                headers=headers,
                timeout=self._timeout,
                allow_redirects=False,
            )
        except requests.Timeout:
            logger.warning("SMS provider request timed out")
            return SMSResult(False, error_code="timeout")
        except requests.RequestException as exc:
            # Log only the exception class: messages can embed the URL.
            logger.warning("SMS provider request failed: %s", type(exc).__name__)
            return SMSResult(False, error_code="connection_error")

        result = self.parse_response(response)
        if not result.accepted:
            logger.warning("SMS provider rejected request: %s", result.error_code)
        return result


def get_sms_provider() -> SMSProvider:
    """Build the provider selected by ``settings.SMS_PROVIDER``."""
    name = settings.SMS_PROVIDER
    if name == "console":
        return ConsoleSMSProvider()
    if name == "mock":
        return MockSMSProvider()
    if name == "http":
        return HTTPSMSProvider(
            url=settings.SMS_API_URL,
            api_key=settings.SMS_API_KEY,
            sender=settings.SMS_SENDER,
            timeout=settings.SMS_TIMEOUT,
        )
    raise ImproperlyConfigured(f"Unknown SMS_PROVIDER {name!r}.")


def build_otp_message(otp: str) -> str:
    minutes = max(1, settings.OTP_EXPIRATION_SECONDS // 60)
    return (
        f"Your verification code is {otp}. "
        f"It expires in {minutes} minute{'s' if minutes != 1 else ''}. "
        "Do not share it with anyone."
    )


def send_otp_sms(phone: str, otp: str) -> SMSResult:
    """Send ``otp`` to ``phone`` via the configured provider."""
    return get_sms_provider().send(phone=phone, message=build_otp_message(otp))
