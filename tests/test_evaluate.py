"""`spillcheck evaluate`: prints the accuracy table and writes it as Markdown."""

from typer.testing import CliRunner

from spillcheck.cli import app
from spillcheck.evaluate import TypeScore
from tests.conftest import FIXTURES

runner = CliRunner(env={"COLUMNS": "200"})


def test_type_score_math():
    s = TypeScore(tp=8, fp=2, found=8, total=16)
    assert s.precision == 0.8
    assert s.recall == 0.5
    assert round(s.f1, 4) == round(2 * 0.8 * 0.5 / 1.3, 4)
    assert TypeScore().f1 == 0.0  # no division by zero


def test_evaluate_command_writes_markdown(tmp_path):
    output = tmp_path / "accuracy.md"
    result = runner.invoke(app, ["evaluate", "--fixtures", str(FIXTURES), "--output", str(output), "--no-ner"])
    assert result.exit_code == 0, result.output
    assert "Detection accuracy" in result.output
    md = output.read_text()
    assert "| Type | Precision | Recall | F1 |" in md
    assert "| AADHAAR | 1.00 | 1.00 | 1.00 |" in md  # checksum-validated, no near-miss false positives


def test_evaluate_missing_fixtures_is_friendly(tmp_path):
    result = runner.invoke(app, ["evaluate", "--fixtures", str(tmp_path)])
    assert result.exit_code == 2
    assert "ground_truth.jsonl" in result.output
