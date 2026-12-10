"""The ``Finding`` record shared by every detector.

It lives in its own tiny module so that ``india.py``, ``common.py`` and
``ner.py`` can import it without importing ``engine.py`` (which imports them):
that would be a circular import. ``engine.py`` re-exports it, so callers can
write ``from spillcheck.detectors.engine import Finding``.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """One piece of personal data found in a text.

    Attributes:
        type: PII type, e.g. "AADHAAR", "PAN", "PHONE_IN", "EMAIL", "PERSON".
        value: the exact matched text (``text[start:end]``). Never print it raw;
            use ``spillcheck.report.masking.mask``.
        start: start offset in the scanned text (inclusive).
        end: end offset in the scanned text (exclusive).
        confidence: 0.0-1.0, how sure the detector is.
        detector: which detector produced it, e.g. "india.aadhaar".
    """

    type: str
    value: str
    start: int
    end: int
    confidence: float
    detector: str

    def overlaps(self, other: "Finding") -> bool:
        """True if the two spans share at least one character."""
        return self.start < other.end and other.start < self.end
