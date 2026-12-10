"""Detectors for Indian identifiers: Aadhaar, PAN, mobile phone, IFSC.

Each ``detect_*`` function takes a text and returns a list of ``Finding``.
They are pure functions (no I/O, no global state), so they are easy to test.
"""

from __future__ import annotations

import re

from spillcheck.detectors.finding import Finding

# ---------------------------------------------------------------------------
# Digit boundaries
# ---------------------------------------------------------------------------
# A number pattern must not start or end in the middle of a longer number.
# Without these, "5564 8350 3056 4138" (a card) would contain an Aadhaar-shaped
# "5564 8350 3056", and the 12-digit "847525534192" would contain a
# phone-shaped "7525534192".
#
#   (?<!\d)       not directly after a digit          ("1|234...")
#   (?<!\d[ -])   not after a digit + separator         ("1 |234...")
#   (?![ -]?\d)   not followed by a digit, or by a separator then a digit
NUM_START = r"(?<!\d)(?<!\d[ -])"
NUM_END = r"(?![ -]?\d)"


def _digits_only(value: str) -> str:
    """Drop spaces, hyphens and '+' so checksums see only the digits."""
    return re.sub(r"\D", "", value)


# ---------------------------------------------------------------------------
# Aadhaar + Verhoeff checksum
# ---------------------------------------------------------------------------
# Aadhaar's last digit is a Verhoeff check digit. Verhoeff (1969) is built on
# the dihedral group D5: the symmetries of a regular pentagon (5 rotations +
# 5 reflections = 10 elements, mapped to the digits 0-9). Unlike ordinary
# addition, this group is NOT commutative (a*b != b*a), and that is exactly
# what lets it notice when two neighbouring digits are swapped.
#
# Three tables:
#   D[a][b]  the group "multiplication" a * b.
#   P[i][d]  a permutation applied to digit d depending on its position i
#            (counted from the right, cycling every 8 positions). Moving a
#            digit to a different position changes how it is scrambled.
#   INV[a]   the inverse of a, i.e. a * INV[a] == 0. Only used to *compute*
#            a check digit, kept here for completeness and tests.
#
# Validation: start with c = 0 and, walking digits right-to-left, do
# c = D[c][P[i % 8][digit]]. The number is valid when c ends at 0.
#
# It catches every single-digit typo and every adjacent transposition
# (e.g. 12 -> 21), which simple "sum mod 10" schemes miss.
VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_is_valid(number: str) -> bool:
    """Return True if ``number`` (digits only, check digit last) passes Verhoeff."""
    if not number.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(payload: str) -> int:
    """Return the digit to append to ``payload`` so the result is Verhoeff-valid.

    Same walk as validation, but every position is shifted by one because the
    check digit will occupy position 0.
    """
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return VERHOEFF_INV[c]


# 12 digits, first digit 2-9 (UIDAI never issues numbers starting 0 or 1),
# optionally grouped 4-4-4 with spaces or hyphens.
AADHAAR_RE = re.compile(NUM_START + r"(?<!\+)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}" + NUM_END)


def detect_aadhaar(text: str) -> list[Finding]:
    """Find Aadhaar numbers: right shape AND a valid Verhoeff check digit."""
    findings = []
    for m in AADHAAR_RE.finditer(text):
        if verhoeff_is_valid(_digits_only(m.group())):
            findings.append(Finding("AADHAAR", m.group(), m.start(), m.end(), 0.9, "india.aadhaar"))
    return findings


# ---------------------------------------------------------------------------
# PAN
# ---------------------------------------------------------------------------
# Format AAAAA9999A. The 4th letter is the holder type:
#   P person, C company, H Hindu undivided family, F firm, A association of
#   persons, T trust, B body of individuals, L local authority,
#   J artificial juridical person, G government.
# PAN has no public checksum, so the holder-type letter is our main filter.
PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")


def detect_pan(text: str) -> list[Finding]:
    """Find PAN numbers."""
    return [Finding("PAN", m.group(), m.start(), m.end(), 0.85, "india.pan") for m in PAN_RE.finditer(text)]


# ---------------------------------------------------------------------------
# Indian mobile phone
# ---------------------------------------------------------------------------
# Optional prefix:
#   +91, optionally followed by a space or hyphen  ("+919876543210", "+91 98...")
#   91 ONLY when followed by a space or hyphen      ("91 98765 43210")
#   0 (trunk prefix)                                ("09876543210")
# A contiguous "91XXXXXXXXXX" is deliberately NOT accepted: it is a plain
# 12-digit number, and would turn 12-digit references starting "91" + 6-9
# into false-positive phones.
PHONE_PREFIX = r"(?:\+91[ -]?|91[ -]|0)?"

# The 10-digit number itself starts with 6-9 and is written as
#   9876543210  |  98765 43210  |  987 654 3210   (space or hyphen separators)
PHONE_BODY = r"(?:[6-9]\d{9}|[6-9]\d{4}[ -]\d{5}|[6-9]\d{2}[ -]\d{3}[ -]\d{4})"

PHONE_RE = re.compile(NUM_START + PHONE_PREFIX + PHONE_BODY + NUM_END)


def detect_phone(text: str) -> list[Finding]:
    """Find Indian mobile numbers (with the prefix, if any, inside the span).

    Confidence is modest: any 10-digit number starting 6-9 matches, so context
    keywords ("mobile", "call") do a lot of work here (see engine.py).
    """
    return [Finding("PHONE_IN", m.group(), m.start(), m.end(), 0.6, "india.phone") for m in PHONE_RE.finditer(text)]


# ---------------------------------------------------------------------------
# IFSC
# ---------------------------------------------------------------------------
# 4-letter bank code, a literal 0 (reserved), then a 6-character branch code.
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")


def detect_ifsc(text: str) -> list[Finding]:
    """Find IFSC bank branch codes."""
    return [Finding("IFSC", m.group(), m.start(), m.end(), 0.85, "india.ifsc") for m in IFSC_RE.finditer(text)]
