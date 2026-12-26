"""Bounded RFC 5322 message parsing."""

from email import policy
from email.message import EmailMessage
from email.parser import BytesParser

MAX_MESSAGE_BYTES = 25 * 1024 * 1024


class EmailParseError(ValueError):
    """Raised when an email sample cannot be safely parsed."""


def parse_email(raw: bytes) -> EmailMessage:
    """Parse raw message bytes without network access or attachment execution."""
    if not isinstance(raw, bytes):
        raise EmailParseError("Email content must be provided as bytes.")
    if not raw:
        raise EmailParseError("Email sample is empty.")
    if len(raw) > MAX_MESSAGE_BYTES:
        raise EmailParseError("Email sample exceeds the 25 MiB size limit.")
    try:
        return BytesParser(policy=policy.default).parsebytes(raw)
    except (ValueError, TypeError) as exc:
        raise EmailParseError(f"Unable to parse email sample: {exc}") from exc
