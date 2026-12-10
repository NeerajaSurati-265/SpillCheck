"""End-to-end: `spillcheck scan-logs` against the prompt-log fixtures."""

import json
import re
from collections import Counter

import pytest
from typer.testing import CliRunner

from spillcheck.cli import app
from tests.conftest import FIXTURES

REGEX_TYPES = ["AADHAAR", "PAN", "PHONE_IN", "IFSC", "EMAIL", "CREDIT_CARD"]
NER_TYPES = ["PERSON", "ADDRESS"]
ORIGINS = ["user", "template", "model_output", "other"]  # table column order
CELL = r"\s*(\d+)\s*│"
ROW = re.compile(r"│\s*([A-Z_]+)\s*│" + CELL * 4 + r"\s*\d+\s*│")  # type, 4 origins, total

# Wide terminal so Rich never wraps a table row.
runner = CliRunner(env={"COLUMNS": "200"})


def _ground_truth():
    rows = [json.loads(line) for line in (FIXTURES / "ground_truth.jsonl").read_text().splitlines()]
    return [r for r in rows if r["file"] == "prompts.jsonl"]


def _origin_counts(output: str) -> Counter:
    """Parse '│ AADHAAR │ 7 │ 9 │ 0 │ 0 │ 16 │' rows into {(origin, type): count}."""
    counts = Counter()
    for match in ROW.finditer(output):
        pii_type = match.group(1)
        for origin, value in zip(ORIGINS, match.groups()[1:]):
            counts[(origin, pii_type)] = int(value)
    return counts


def _metric(output: str, name: str) -> int:
    return int(re.search(rf"{name}\s*│\s*(\d+)", output).group(1))


@pytest.fixture(scope="module")
def scan_output():
    result = runner.invoke(app, ["scan-logs", str(FIXTURES / "prompts.jsonl")])
    assert result.exit_code == 1, result.output  # fixtures hold High-risk PII; default --fail-on high
    return result.output


def test_summary(scan_output):
    assert _metric(scan_output, "records scanned") == 100
    assert 0 < _metric(scan_output, "records with PII") <= 100


def test_per_origin_counts_match_ground_truth(scan_output):
    truth = Counter((r["origin"], r["type"]) for r in _ground_truth())
    counts = _origin_counts(scan_output)
    for origin in ("user", "template"):
        for pii_type in REGEX_TYPES:
            expected = truth[(origin, pii_type)]
            assert abs(counts[(origin, pii_type)] - expected) <= max(1, 0.05 * expected), (origin, pii_type)
        for pii_type in NER_TYPES:  # NER recall is fuzzy; only check it runs
            assert counts[(origin, pii_type)] > 0, (origin, pii_type)
    # the fixture has no assistant messages
    assert sum(v for (origin, _), v in counts.items() if origin == "model_output") == 0


def test_template_leaks_table(scan_output):
    assert "Template leaks" in scan_output
    for snippet in ("Customer profile: name={PERSON}", "phone={PHONE_IN}", "email={EMAIL}", "aadhaar={AADHAAR}"):
        assert snippet in scan_output


def test_no_raw_pii_in_output(scan_output):
    for row in _ground_truth():
        raw = row["value"]
        if row["type"] in NER_TYPES:
            forms = {raw}
        else:
            stripped = re.sub(r"[\s-]", "", raw)
            digits = re.sub(r"\D", "", raw)
            forms = {raw, stripped} | ({digits} if len(digits) >= 8 else set())
        for form in forms:
            assert form not in scan_output, f"raw {row['type']} leaked"


def test_langsmith_fixture_via_cli():
    args = ["scan-logs", str(FIXTURES / "langsmith_export.json"), "--format", "langsmith", "--no-ner"]
    result = runner.invoke(app, args)
    assert result.exit_code == 1, result.output  # template Aadhaar is High risk
    assert _metric(result.output, "records scanned") == 6
    counts = _origin_counts(result.output)
    assert counts[("template", "AADHAAR")] == 3
    assert counts[("model_output", "EMAIL")] == 1  # the AI echoed the customer's email
    assert counts[("user", "PHONE_IN")] == 1
    assert "aadhaar={AADHAAR}" in result.output
    assert "nilima.nath47@yahoo.co.in" not in result.output


def test_bad_path_is_friendly(tmp_path):
    result = runner.invoke(app, ["scan-logs", str(tmp_path / "nope.jsonl")])
    assert result.exit_code == 2
    assert "Error:" in result.output
    assert "does not exist" in result.output
    assert "Traceback" not in result.output


def test_unknown_format_is_friendly():
    result = runner.invoke(app, ["scan-logs", str(FIXTURES / "prompts.jsonl"), "--format", "csv"])
    assert result.exit_code == 2
    assert "Unknown format" in result.output
