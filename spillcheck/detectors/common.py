"""Detectors for common (non-India-specific) PII: email and payment cards."""

from __future__ import annotations

import re

from spillcheck.detectors.finding import Finding
from spillcheck.detectors.india import NUM_END, NUM_START, _digits_only

# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------
# Pragmatic, not full RFC 5322: local part of letters/digits/._%+-, an "@",
# a domain of labels, and a 2+ letter top-level domain.
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")


def detect_email(text: str) -> list[Finding]:
    """Find email addresses."""
    return [Finding("EMAIL", m.group(), m.start(), m.end(), 0.95, "common.email") for m in EMAIL_RE.finditer(text)]


# ---------------------------------------------------------------------------
# Payment card + Luhn checksum
# ---------------------------------------------------------------------------
# Card numbers end in a Luhn check digit (ISO/IEC 7812). Walking right-to-left,
# double every second digit (subtract 9 if the result is > 9), add everything
# up; a valid number gives a total divisible by 10. It catches every
# single-digit typo and most adjacent swaps, and it means a random 16-digit
# number has only a 1-in-10 chance of passing.


def luhn_is_valid(number: str) -> bool:
    """Return True if ``number`` (digits only, check digit last) passes Luhn."""
    if not number.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:  # every second digit from the right (not the check digit)
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# 13-19 digits, each optionally preceded by a single space or hyphen
# (covers "4111111111111111", "4111 1111 1111 1111", "4111-1111-...").
CARD_RE = re.compile(NUM_START + r"\d(?:[ -]?\d){12,18}" + NUM_END)


def detect_credit_card(text: str) -> list[Finding]:
    """Find card numbers: 13-19 digits that pass the Luhn check."""
    findings = []
    for m in CARD_RE.finditer(text):
        if luhn_is_valid(_digits_only(m.group())):
            findings.append(Finding("CREDIT_CARD", m.group(), m.start(), m.end(), 0.9, "common.card"))
    return findings
