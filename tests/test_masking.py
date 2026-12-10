"""Tests for masking: formats, and that no full value ever survives masking."""

import json
from pathlib import Path

import pytest

from spillcheck.report.masking import mask

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.mark.parametrize(
    "type_, value, expected",
    [
        ("AADHAAR", "2345 6789 0124", "XXXX XXXX 0124"),
        ("AADHAAR", "234567890124", "XXXX XXXX 0124"),
        ("CREDIT_CARD", "5564-8350-3056-4138", "XXXX XXXX XXXX 4138"),
        ("PHONE_IN", "+91 98765 43210", "XXXXXX3210"),
        ("PAN", "TGECQ5288A", "XXXXXX288A"),
        ("EMAIL", "riya.shah@gmail.com", "r***@gmail.com"),
        ("IFSC", "HDFC0U5BHXT", "HDFC0XXXXXX"),
        ("PERSON", "Anvi Konda", "A*** K***"),
        ("ADDRESS", "H.No. 316, Setty Road, Ujjain-534192", "H***"),
        ("EMPLOYEE_ID", "EMP-123456", "E***"),
        ("UNKNOWN", "", "***"),
    ],
)
def test_mask_formats(type_, value, expected):
    assert mask(type_, value) == expected


def test_no_ground_truth_value_survives_masking():
    for line in (FIXTURES / "ground_truth.jsonl").read_text().splitlines():
        row = json.loads(line)
        masked = mask(row["type"], row["value"])
        assert row["value"] not in masked, f"{row['type']} value leaked through mask()"
