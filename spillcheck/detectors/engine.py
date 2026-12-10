"""The detection engine: run every detector, boost by context, merge overlaps.

Public API:
    detect(text, rules=None, use_ner=True) -> list[Finding]
    load_rules(path) -> list[CustomRule]
    Finding (re-exported from finding.py)
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from spillcheck.detectors import common, india, ner
from spillcheck.detectors.finding import Finding

__all__ = ["Finding", "CustomRule", "load_rules", "detect", "CONTEXT_WINDOW", "CONTEXT_BOOST"]

# ---------------------------------------------------------------------------
# Built-in detectors
# ---------------------------------------------------------------------------
REGEX_DETECTORS: list[Callable[[str], list[Finding]]] = [
    india.detect_aadhaar,
    india.detect_pan,
    india.detect_phone,
    india.detect_ifsc,
    common.detect_email,
    common.detect_credit_card,
]

# When two findings overlap, the more *specific* type wins. Checksum-validated
# types come first: a 12-digit Verhoeff-valid number is far more likely an
# Aadhaar than a phone. NER types come last because they are the fuzziest.
# Custom rules sit between the built-in regex types and NER.
SPECIFICITY = {
    "AADHAAR": 0,
    "CREDIT_CARD": 1,
    "PAN": 2,
    "IFSC": 3,
    "EMAIL": 4,
    "PHONE_IN": 5,
    # custom types -> CUSTOM_RANK
    "PERSON": 7,
    "ADDRESS": 8,
}
CUSTOM_RANK = 6

# Fix actions a custom rule may pick with ``fix:`` in pii_rules.yaml (see spillcheck/fixes/suggest.py).
FIX_ACTIONS = ("remove", "mask", "pseudonymise", "generalise", "keep")

# ---------------------------------------------------------------------------
# Context keywords
# ---------------------------------------------------------------------------
# A keyword shortly BEFORE a match ("Aadhaar: 2345 ...", "call me on 98...")
# raises confidence. Keywords are per type, so "card" boosts a card number
# but not an Aadhaar.
CONTEXT_WINDOW = 40  # characters to look back
CONTEXT_BOOST = 0.1

CONTEXT_KEYWORDS: dict[str, list[str]] = {
    "AADHAAR": ["aadhaar", "aadhar", "uid", "uidai"],
    "PAN": ["pan", "permanent account number"],
    "PHONE_IN": ["mobile", "mob", "phone", "ph", "call", "callback", "contact", "whatsapp", "tel"],
    "CREDIT_CARD": ["card", "credit", "debit", "visa", "mastercard", "rupay"],
    "IFSC": ["ifsc", "branch"],
    "EMAIL": ["email", "e-mail", "mail"],
}


# ---------------------------------------------------------------------------
# Custom rules from pii_rules.yaml
# ---------------------------------------------------------------------------
@dataclass
class CustomRule:
    """A user-defined PII type loaded from ``pii_rules.yaml``."""

    name: str
    regex: re.Pattern[str]
    severity: str = "medium"
    keywords: list[str] = field(default_factory=list)
    fix: str = "mask"  # suggested fix action (see spillcheck/fixes/suggest.py)

    def detect(self, text: str) -> list[Finding]:
        return [
            Finding(self.name, m.group(), m.start(), m.end(), 0.7, f"custom:{self.name}")
            for m in self.regex.finditer(text)
        ]


def load_rules(path: str | Path = "pii_rules.yaml") -> list[CustomRule]:
    """Load custom rules. A missing file is fine (returns []); a bad regex is not."""
    path = Path(path)
    if not path.exists():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = []
    for entry in data.get("rules", []):
        name = entry["name"]
        try:
            pattern = re.compile(entry["regex"])
        except re.error as exc:
            raise ValueError(f"Invalid regex in custom rule '{name}': {exc}") from exc
        severity = str(entry.get("severity", "medium")).lower()
        if severity not in ("low", "medium", "high"):
            raise ValueError(f"Custom rule '{name}': severity must be low, medium or high, got '{severity}'")
        fix = str(entry.get("fix", "mask")).lower()
        if fix not in FIX_ACTIONS:
            raise ValueError(f"Custom rule '{name}': fix must be one of {', '.join(FIX_ACTIONS)}, got '{fix}'")
        rules.append(
            CustomRule(
                name=name,
                regex=pattern,
                severity=severity,
                fix=fix,
                keywords=[k.lower() for k in entry.get("keywords", [])],
            )
        )
    return rules


# ---------------------------------------------------------------------------
# Engine steps
# ---------------------------------------------------------------------------
def _has_context(text: str, finding: Finding, keywords: list[str]) -> bool:
    """True if any keyword appears (as a whole word) just before the finding."""
    window = text[max(0, finding.start - CONTEXT_WINDOW) : finding.start].lower()
    return any(re.search(rf"\b{re.escape(k)}\b", window) for k in keywords)


def _boost(text: str, finding: Finding, keywords: list[str]) -> Finding:
    """Return the finding with confidence raised by CONTEXT_BOOST (max 1.0) if context matches."""
    if not keywords or not _has_context(text, finding, keywords):
        return finding
    new_conf = round(min(1.0, finding.confidence + CONTEXT_BOOST), 2)
    return Finding(finding.type, finding.value, finding.start, finding.end, new_conf, finding.detector)


def _merge_overlaps(findings: list[Finding]) -> list[Finding]:
    """Keep one finding per overlapping region.

    Rank by (most specific type, highest confidence, longest span), then
    greedily keep each finding that doesn't overlap one already kept.
    """
    ranked = sorted(
        findings,
        key=lambda f: (SPECIFICITY.get(f.type, CUSTOM_RANK), -f.confidence, -(f.end - f.start)),
    )
    kept: list[Finding] = []
    for f in ranked:
        if not any(f.overlaps(k) for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda f: f.start)


def detect(text: str, *, rules: list[CustomRule] | None = None, use_ner: bool = True) -> list[Finding]:
    """Find all PII in ``text``.

    Args:
        text: the text to scan.
        rules: custom rules (see ``load_rules``); None means no custom rules.
        use_ner: run Presidio/spaCy for PERSON/ADDRESS (slower). Set False
            for regex-only scans.

    Returns:
        Non-overlapping findings sorted by start offset.
    """
    rules = rules or []
    keywords = dict(CONTEXT_KEYWORDS)
    for rule in rules:
        keywords[rule.name] = rule.keywords

    # 1. run every detector
    findings: list[Finding] = []
    for detector in REGEX_DETECTORS:
        findings.extend(detector(text))
    for rule in rules:
        findings.extend(rule.detect(text))
    if use_ner:
        findings.extend(ner.detect_names_addresses(text))

    # 2. context boost, 3. merge overlaps
    findings = [_boost(text, f, keywords.get(f.type, [])) for f in findings]
    return _merge_overlaps(findings)
