"""Exit codes: 0 clean / below --fail-on, 1 at or above --fail-on, 2 usage errors.

Uses tiny hand-written prompt logs (regex-only, --no-ner) so each case is
fast and its expected risk is obvious from the scoring table.
"""

import json

import pytest
from typer.testing import CliRunner

from spillcheck.cli import app
from tests.fixtures.generate import verhoeff_check_digit

runner = CliRunner(env={"COLUMNS": "200"})

AADHAAR = "23456789012" + str(verhoeff_check_digit("23456789012"))  # valid checksum, high severity
IFSC = "SBIN0001234"  # low severity


def _write_log(tmp_path, system: str, user: str):
    path = tmp_path / "log.jsonl"
    record = {"id": "r1", "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    path.write_text(json.dumps(record) + "\n")
    return path


def _run(path, *flags):
    return runner.invoke(app, ["scan-logs", str(path), "--no-ner", *flags])


@pytest.mark.parametrize(
    "user_text, flags, expected",
    [
        # Aadhaar typed by a user: High at default (public, external) exposure.
        (f"my aadhaar is {AADHAAR}", [], 1),
        (f"my aadhaar is {AADHAAR}", ["--fail-on", "none"], 0),
        # Same Aadhaar, internal tool + local model: Medium.
        (f"my aadhaar is {AADHAAR}", ["--exposure", "internal", "--llm", "local"], 0),
        (f"my aadhaar is {AADHAAR}", ["--exposure", "internal", "--llm", "local", "--fail-on", "medium"], 1),
        # IFSC internal + local: Low, below every threshold.
        (f"my branch IFSC is {IFSC}", ["--exposure", "internal", "--llm", "local", "--fail-on", "medium"], 0),
        # No PII at all.
        ("How do I reset my password?", ["--fail-on", "medium"], 0),
    ],
)
def test_exit_code_matrix(tmp_path, user_text, flags, expected):
    path = _write_log(tmp_path, "You are a helpful bot.", user_text)
    result = _run(path, *flags)
    assert result.exit_code == expected, result.output


def test_template_bump_changes_exit_code(tmp_path):
    """IFSC in the system prompt is template PII: Low -> Medium, so --fail-on medium trips."""
    path = _write_log(tmp_path, f"Customer IFSC={IFSC}.", "What are your hours?")
    result = _run(path, "--exposure", "internal", "--llm", "local", "--fail-on", "medium")
    assert result.exit_code == 1, result.output


def test_bad_report_format_is_usage_error(tmp_path):
    path = _write_log(tmp_path, "hi", "hi")
    result = _run(path, "--report", "md,pdf")
    assert result.exit_code == 2
    assert "Unknown report format" in result.output


def test_missing_rules_file_is_usage_error(tmp_path):
    path = _write_log(tmp_path, "hi", "hi")
    result = _run(path, "--rules", str(tmp_path / "nope.yaml"))
    assert result.exit_code == 2
    assert "Rules file does not exist" in result.output


def test_custom_rule_severity_drives_exit_code(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules:\n  - name: EMPLOYEE_ID\n    regex: '\\bEMP-\\d{6}\\b'\n    severity: high\n")
    path = _write_log(tmp_path, "You are a helpful bot.", "I am EMP-123456")
    assert _run(path, "--rules", str(rules)).exit_code == 1  # high x (public, external) = High

    rules.write_text("rules:\n  - name: EMPLOYEE_ID\n    regex: '\\bEMP-\\d{6}\\b'\n    severity: low\n")
    assert _run(path, "--rules", str(rules)).exit_code == 0  # low x 3 = Medium, below --fail-on high
