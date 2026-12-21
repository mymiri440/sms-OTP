"""Low-level OTP primitives: generation, HMAC hashing, constant-time compare.

Nothing here touches the database or Django settings, so it is trivially
testable. The caller supplies the secret.
"""
import hashlib
import hmac
import secrets
from uuid import UUID


def generate_otp(length: int = 6) -> str:
    """Return a cryptographically secure, zero-padded numeric OTP."""
    return f"{secrets.randbelow(10**length):0{length}d}"


def hash_otp(
    otp: str,
    secret_key: str,
    phone: str,
    challenge_id: "str | UUID",
) -> str:
    """HMAC-SHA256 of the OTP, bound to the phone number and challenge id.

    Binding the message to ``challenge_id`` and ``phone`` means a hash copied
    from one challenge is useless for another, and identical OTPs in different
    challenges produce unrelated hashes. The fields are delimited with ``:``;
    the phone (``+`` and digits), the UUID (hex and dashes) and the OTP
    (digits) can never contain ``:``, so the encoding is unambiguous.
    """
    message = f"{challenge_id}:{phone}:{otp}".encode("utf-8")
    key = secret_key.encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_otp_hash(
    expected_hash: str,
    otp: str,
    secret_key: str,
    phone: str,
    challenge_id: "str | UUID",
) -> bool:
    """Constant-time check that ``otp`` matches ``expected_hash``."""
    candidate = hash_otp(otp, secret_key, phone, challenge_id)
    return hmac.compare_digest(
        candidate.encode("ascii"), expected_hash.encode("ascii", "ignore")
    )
