"""Mask PII values before they are shown anywhere (terminal, reports, logs).

An audit tool must not become a leak itself, so every later output path
calls ``mask``. Rule of thumb: reveal at most the last 4 characters of the
identifying part (plus non-identifying context such as an email domain or
an IFSC bank code). That is enough for a human to recognise "which one",
but not enough to use the value.
"""

from __future__ import annotations

import re


def _last4_digits(value: str) -> str:
    return re.sub(r"\D", "", value)[-4:]


def mask(pii_type: str, value: str) -> str:
    """Return a masked, display-safe version of ``value`` for ``pii_type``.

    >>> mask("AADHAAR", "2345 6789 0124")
    'XXXX XXXX 0124'
    >>> mask("EMAIL", "riya.shah@gmail.com")
    'r***@gmail.com'
    """
    if pii_type == "AADHAAR":
        return f"XXXX XXXX {_last4_digits(value)}"
    if pii_type == "CREDIT_CARD":
        return f"XXXX XXXX XXXX {_last4_digits(value)}"
    if pii_type == "PHONE_IN":
        return f"XXXXXX{_last4_digits(value)}"
    if pii_type == "PAN":
        return "X" * (len(value) - 4) + value[-4:]
    if pii_type == "EMAIL" and "@" in value:
        local, domain = value.rsplit("@", 1)
        return f"{local[:1]}***@{domain}"
    if pii_type == "IFSC":
        # The first 4 letters are the bank code (public); the branch part is masked.
        return value[:5] + "X" * (len(value) - 5)
    if pii_type == "PERSON":
        return " ".join(f"{word[:1]}***" for word in value.split()) or "***"
    # ADDRESS, custom types and anything unknown: first character only.
    return f"{value[:1]}***" if value else "***"
