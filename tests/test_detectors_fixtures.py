"""Accuracy of ``detect`` on the Milestone 1 fixtures vs ground_truth.jsonl.

Run with ``pytest -s tests/test_detectors_fixtures.py`` to see the table.

Matching rule: within the same document, a prediction counts as a true
positive if it overlaps a ground-truth span of the same type. We use overlap
rather than exact offsets because NER boundaries are fuzzy (spaCy may tag
"Setty Road, Ujjain" for the address "H.No. 316, Setty Road, Ujjain-534192").
"""

import json
from collections import Counter, defaultdict
from pathlib import Path

import pytest

from spillcheck.detectors.engine import detect

FIXTURES = Path(__file__).resolve().parent / "fixtures"

REGEX_TYPES = ["AADHAAR", "PAN", "PHONE_IN", "IFSC", "EMAIL", "CREDIT_CARD"]
NER_TYPES = ["PERSON", "ADDRESS"]
CHECKSUM_TYPES = ["AADHAAR", "CREDIT_CARD"]


def _overlaps(a_start, a_end, b_start, b_end):
    return a_start < b_end and b_start < a_end


@pytest.fixture(scope="module")
def scores():
    """Per-type precision/recall over documents.jsonl (computed once)."""
    docs = [json.loads(line) for line in (FIXTURES / "documents.jsonl").read_text().splitlines()]
    truth = defaultdict(list)
    for line in (FIXTURES / "ground_truth.jsonl").read_text().splitlines():
        row = json.loads(line)
        if row["file"] == "documents.jsonl" and row["field"] == "text":
            truth[row["record_id"]].append(row)

    tp, fp, found, total = Counter(), Counter(), Counter(), Counter()
    for doc in docs:
        preds = detect(doc["text"])
        gold = truth[doc["id"]]
        for p in preds:  # precision side: is each prediction real?
            hit = any(g["type"] == p.type and _overlaps(p.start, p.end, g["start"], g["end"]) for g in gold)
            (tp if hit else fp)[p.type] += 1
        for g in gold:  # recall side: was each real value found?
            total[g["type"]] += 1
            if any(p.type == g["type"] and _overlaps(p.start, p.end, g["start"], g["end"]) for p in preds):
                found[g["type"]] += 1

    result = {}
    for t in REGEX_TYPES + NER_TYPES:
        predicted = tp[t] + fp[t]
        result[t] = {
            "precision": tp[t] / predicted if predicted else 0.0,
            "recall": found[t] / total[t] if total[t] else 0.0,
            "tp": tp[t],
            "fp": fp[t],
            "found": found[t],
            "total": total[t],
        }

    print("\n\nDetector accuracy on tests/fixtures/documents.jsonl")
    print(f"{'type':<12}{'precision':>10}{'recall':>8}   tp  fp  found/total")
    for t, s in result.items():
        print(
            f"{t:<12}{s['precision']:>10.2f}{s['recall']:>8.2f}"
            f"  {s['tp']:>3} {s['fp']:>3}  {s['found']:>3}/{s['total']}"
        )
    return result


@pytest.mark.parametrize("pii_type", REGEX_TYPES)
def test_regex_types_recall(scores, pii_type):
    assert scores[pii_type]["recall"] >= 0.95


@pytest.mark.parametrize("pii_type", CHECKSUM_TYPES)
def test_checksum_types_reject_near_misses(scores, pii_type):
    # The fixtures contain bad-Verhoeff and bad-Luhn near-misses; they must not match.
    assert scores[pii_type]["precision"] >= 0.95
