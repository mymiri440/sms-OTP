"""Phone number normalisation.

Numbers are stored in E.164 form: ``+`` followed by 8-15 digits, the first
being non-zero. This is a *format* check only; it does not verify that the
number is assigned or reachable (the SMS OTP does that). Swap in the
``phonenumbers`` package here if you need per-country validation.
"""
import re

_SEPARATORS = re.compile(r"[\s\-().]")
_E164 = re.compile(r"\+[1-9][0-9]{7,14}")

# Mirrored by the database CHECK constraint on User.phone.
E164_REGEX = r"^\+[1-9][0-9]{7,14}$"


class InvalidPhoneNumber(ValueError):
    """Raised when a value cannot be normalised to E.164."""


def normalize_phone(raw: object) -> str:
    """Return ``raw`` in E.164 form or raise :class:`InvalidPhoneNumber`."""
    if not isinstance(raw, str):
        raise InvalidPhoneNumber("Phone number must be a string.")
    cleaned = _SEPARATORS.sub("", raw.strip())
    if cleaned.startswith("00"):  # international call prefix, e.g. 0049...
        cleaned = "+" + cleaned[2:]
    if not _E164.fullmatch(cleaned):
        raise InvalidPhoneNumber("Phone number is not valid E.164.")
    return cleaned
