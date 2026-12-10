"""End-to-end: `spillcheck scan-db chroma` against the fixture DB."""

import json
import re
from collections import Counter

import pytest
from typer.testing import CliRunner

from spillcheck.cli import app
from tests.conftest import FIXTURES

REGEX_TYPES = ["AADHAAR", "PAN", "PHONE_IN", "IFSC", "EMAIL", "CREDIT_CARD"]
NER_TYPES = ["PERSON", "ADDRESS"]
SECRET_TYPES = REGEX_TYPES  # every fixed-format type: mask everything, test everything

# Wide terminal so Rich never wraps a table row.
runner = CliRunner(env={"COLUMNS": "200"})


def _ground_truth():
    rows = [json.loads(line) for line in (FIXTURES / "ground_truth.jsonl").read_text().splitlines()]
    return [r for r in rows if r["file"] == "documents.jsonl"]


def _summary_counts(output: str) -> Counter:
    """Parse rows like '│ support_docs │ AADHAAR │ 13 │' from the summary table."""
    counts = Counter()
    for pii_type, count in re.findall(r"support_docs\s*│\s*([A-Za-z_ ]+?)\s*│\s*(\d+)\s*│", output):
        counts[pii_type] = int(count)
    return counts


@pytest.fixture(scope="module")
def scan_output(chroma_fixture_path):
    result = runner.invoke(app, ["scan-db", "chroma", "--path", str(chroma_fixture_path)])
    assert result.exit_code == 1, result.output  # fixtures hold High-risk PII; default --fail-on high
    return result.output


def test_summary_shows_chunks(scan_output):
    counts = _summary_counts(scan_output)
    assert counts["chunks scanned"] == 200
    assert 0 < counts["chunks with PII"] <= 200


def test_counts_match_ground_truth(scan_output):
    truth = Counter(r["type"] for r in _ground_truth())
    counts = _summary_counts(scan_output)
    for pii_type in REGEX_TYPES:
        assert abs(counts[pii_type] - truth[pii_type]) <= max(1, 0.05 * truth[pii_type]), pii_type
    for pii_type in NER_TYPES:  # NER recall is ~0.4-0.6; only check it runs
        assert counts[pii_type] > 0, pii_type


def test_no_raw_secrets_in_output(scan_output):
    for row in _ground_truth():
        if row["type"] not in SECRET_TYPES:
            continue
        raw = row["value"]
        stripped = re.sub(r"[\s-]", "", raw)
        digits = re.sub(r"\D", "", raw)
        forms = {raw, stripped}
        if len(digits) >= 8:  # numeric IDs/phones: also the bare digits
            forms.add(digits)
        for form in forms:
            assert form not in scan_output, f"raw {row['type']} leaked"


def test_findings_table_is_masked(scan_output):
    assert "Findings (top 50 by risk)" in scan_output
    assert "XXXX XXXX" in scan_output


def test_batch_size_does_not_change_counts(chroma_fixture_path, scan_output):
    result = runner.invoke(app, ["scan-db", "chroma", "--path", str(chroma_fixture_path), "--batch-size", "7"])
    assert result.exit_code == 1
    assert _summary_counts(result.output) == _summary_counts(scan_output)


def test_bad_path_is_friendly(tmp_path):
    result = runner.invoke(app, ["scan-db", "chroma", "--path", str(tmp_path / "nope")])
    assert result.exit_code == 2
    assert "Error:" in result.output
    assert "does not exist" in result.output
    assert "Traceback" not in result.output


def test_no_ner_flag_skips_names(chroma_fixture_path, scan_output):
    result = runner.invoke(app, ["scan-db", "chroma", "--path", str(chroma_fixture_path), "--no-ner"])
    assert result.exit_code == 1, result.output
    counts = _summary_counts(result.output)
    full = _summary_counts(scan_output)
    for pii_type in NER_TYPES:
        assert counts[pii_type] == 0
    for pii_type in REGEX_TYPES:  # regex results unchanged
        assert counts[pii_type] == full[pii_type]
