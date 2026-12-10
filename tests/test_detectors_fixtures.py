"""Accuracy of ``detect`` on the Milestone 1 fixtures vs ground_truth.jsonl.

Run ``spillcheck evaluate`` to see the full table (it uses the same code).

Matching rule: within the same document, a prediction counts as a true
positive if it overlaps a ground-truth span of the same type. We use overlap
rather than exact offsets because NER boundaries are fuzzy (spaCy may tag
"Setty Road, Ujjain" for the address "H.No. 316, Setty Road, Ujjain-534192").
"""

from pathlib import Path

import pytest

from spillcheck.evaluate import evaluate

FIXTURES = Path(__file__).resolve().parent / "fixtures"

REGEX_TYPES = ["AADHAAR", "PAN", "PHONE_IN", "IFSC", "EMAIL", "CREDIT_CARD"]
CHECKSUM_TYPES = ["AADHAAR", "CREDIT_CARD"]


@pytest.fixture(scope="module")
def scores():
    """Per-type scores over documents.jsonl (computed once). Same code as `spillcheck evaluate`."""
    return evaluate(FIXTURES, files=["documents.jsonl"])


@pytest.mark.parametrize("pii_type", REGEX_TYPES)
def test_regex_types_recall(scores, pii_type):
    assert scores[pii_type].recall >= 0.95


@pytest.mark.parametrize("pii_type", CHECKSUM_TYPES)
def test_checksum_types_reject_near_misses(scores, pii_type):
    # The fixtures contain bad-Verhoeff and bad-Luhn near-misses; they must not match.
    assert scores[pii_type].precision >= 0.95
