"""Terminal findings table: readable at 100 columns, Conf dropped below that."""

import json
import re

import pytest
from typer.testing import CliRunner

from spillcheck.cli import app
from tests.fixtures.generate import verhoeff_check_digit

from tests.fixtures.generate import verhoeff_check_digit  # noqa: E402

AADHAAR = "23456789012" + str(verhoeff_check_digit("23456789012"))


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "log.jsonl"
    record = {
        "id": "req-0001",
        "messages": [
            {"role": "system", "content": "You are a helpful bot."},
            {"role": "user", "content": f"aadhaar {AADHAAR}, mail riya.shah@rediffmail.com"},
        ],
    }
    path.write_text(json.dumps(record) + "\n")
    return path


def _findings_table(columns: int, log, *flags) -> str:
    result = CliRunner(env={"COLUMNS": str(columns)}).invoke(
        app, ["scan-logs", str(log), "--no-ner", "--fail-on", "none", *flags]
    )
    assert result.exit_code == 0, result.output
    return result.output[result.output.index("Findings (top") :]


@pytest.mark.parametrize("columns", [80, 100])
def test_rows_do_not_wrap(columns, log):
    table = _findings_table(columns, log)
    # Each masked value, record id and type sits whole on one row.
    assert re.search(r"│ req-0001 │.*│ AADHAAR\s*│ XXXX XXXX \d{4}\s*│", table)
    assert re.search(r"│ req-0001 │.*│ EMAIL\s*│ r\*\*\*@rediffmail\.com\s*│", table)
    assert all(len(line) <= columns for line in table.splitlines())


def test_conf_column_shown_at_100_columns(log):
    assert "Conf" in _findings_table(100, log)


def test_conf_column_dropped_below_100_columns(log):
    table = _findings_table(99, log)
    assert "Conf" not in table
    assert "Risk" in table


def test_fix_column_and_how_to_fix(log):
    output = _findings_table(100, log)
    assert "┃ Fix" in output
    assert re.search(r"│ AADHAAR\s*│.*│ remove\s*│", output)
    assert re.search(r"│ EMAIL\s*│.*│ mask\s*│", output)
    assert "How to fix" in output


def test_no_suggestions_hides_fix_column(log):
    output = _findings_table(100, log, "--no-suggestions")
    assert "┃ Fix" not in output
    assert "How to fix" not in output


def test_fix_column_dropped_below_100_columns(log):
    output = _findings_table(99, log)
    assert "┃ Fix" not in output
    assert "How to fix" in output  # the grouped actions are still shown
