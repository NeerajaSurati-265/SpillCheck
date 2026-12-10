"""Markdown + JSON reports: valid, complete, and never containing raw PII."""

import json
import re

import pytest
from typer.testing import CliRunner

from spillcheck.cli import app
from spillcheck.report import parse_formats
from spillcheck.report.markdown import _cell
from tests.conftest import FIXTURES

runner = CliRunner(env={"COLUMNS": "200"})

FIXED_FORMAT_TYPES = {"AADHAAR", "PAN", "PHONE_IN", "IFSC", "EMAIL", "CREDIT_CARD"}


def _raw_forms(value: str) -> set[str]:
    """The raw value plus the spellings a leak could take (no spaces/dashes, bare digits)."""
    forms = {value, re.sub(r"[\s-]", "", value)}
    digits = re.sub(r"\D", "", value)
    if len(digits) >= 8:
        forms.add(digits)
    return forms


def _ground_truth(file: str) -> list[dict]:
    rows = [json.loads(line) for line in (FIXTURES / "ground_truth.jsonl").read_text().splitlines()]
    return [r for r in rows if r["file"] == file]


def _assert_no_raw_pii(text: str, file: str) -> None:
    for row in _ground_truth(file):
        if row["type"] in FIXED_FORMAT_TYPES:
            for form in _raw_forms(row["value"]):
                assert form not in text, f"raw {row['type']} leaked"
        else:  # PERSON / ADDRESS: the full value must never appear
            assert row["value"] not in text, f"raw {row['type']} leaked"


def _written(tmp_path, ext: str) -> str:
    [path] = list(tmp_path.glob(f"spillcheck-*.{ext}"))
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def logs_reports(tmp_path_factory):
    out = tmp_path_factory.mktemp("logs-reports")
    args = ["scan-logs", str(FIXTURES / "prompts.jsonl"), "--report", "md,json", "--out", str(out), "--fail-on", "none"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "Report written:" in result.output
    return _written(out, "md"), _written(out, "json")


@pytest.fixture(scope="module")
def db_reports(tmp_path_factory, chroma_fixture_path):
    out = tmp_path_factory.mktemp("db-reports")
    args = ["scan-db", "chroma", "--path", str(chroma_fixture_path), "--exposure", "internal", "--llm", "local"]
    args += ["--report", "json,md", "--out", str(out), "--fail-on", "none"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    return _written(out, "md"), _written(out, "json")


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def test_logs_json_is_valid_and_complete(logs_reports):
    report = json.loads(logs_reports[1])
    assert report["report_type"] == "scan-logs"
    meta = report["metadata"]
    assert meta["command"] == "scan-logs"
    assert meta["target"].endswith("prompts.jsonl")
    assert meta["flags"]["exposure"] == "public" and meta["flags"]["llm"] == "external"
    assert "started_at" in meta

    summary = report["summary"]
    assert summary["records_scanned"] == 100
    assert summary["findings"] == len(report["findings"]) > 0
    assert sum(summary["by_risk"].values()) == summary["findings"]
    # per-type risk counts add up to the findings of that type
    for pii_type, counts in report["risk_by_type"].items():
        assert sum(counts.values()) == sum(1 for f in report["findings"] if f["type"] == pii_type)
    assert report["template_leaks"], "fixtures contain template leaks"
    assert all("value" not in f for f in report["findings"])  # only value_masked
    assert {f["risk"] for f in report["findings"]} <= {"High", "Medium", "Low"}


def test_db_json_is_valid_and_complete(db_reports):
    report = json.loads(db_reports[1])
    assert report["report_type"] == "scan-db"
    assert report["metadata"]["flags"]["exposure"] == "internal"
    assert report["summary"]["chunks_scanned"] == 200
    assert report["summary"]["collections"][0]["name"] == "support_docs"
    assert sum(report["summary"]["by_risk"].values()) == len(report["findings"])
    # internal + local: nothing reaches High for built-in types
    assert report["summary"]["by_risk"]["High"] == 0


def test_findings_sorted_by_risk(logs_reports):
    order = {"High": 0, "Medium": 1, "Low": 2}
    risks = [order[f["risk"]] for f in json.loads(logs_reports[1])["findings"]]
    assert risks == sorted(risks)


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------
def test_logs_markdown_sections(logs_reports):
    md = logs_reports[0]
    for heading in ("## Scan metadata", "## Summary", "## Risk by PII type", "## PII by origin",
                    "## Template leaks", "## Findings"):
        assert heading in md
    assert "XXXX XXXX" in md  # masked Aadhaar


def test_db_markdown_sections(db_reports):
    md = db_reports[0]
    for heading in ("## Scan metadata", "## Summary", "## Risk by PII type", "## Findings"):
        assert heading in md
    assert "Chunks scanned: **200**" in md


def test_markdown_cell_escapes_pipes_and_stars():
    assert _cell("a|b") == "`a\\|b`"
    assert _cell("r***@gmail.com") == "`r***@gmail.com`"
    assert _cell(None) == ""


# ---------------------------------------------------------------------------
# No raw PII, anywhere
# ---------------------------------------------------------------------------
def test_logs_reports_have_no_raw_pii(logs_reports):
    for text in logs_reports:
        _assert_no_raw_pii(text, "prompts.jsonl")


def test_db_reports_have_no_raw_pii(db_reports):
    for text in db_reports:
        _assert_no_raw_pii(text, "documents.jsonl")


# ---------------------------------------------------------------------------
# --report parsing
# ---------------------------------------------------------------------------
def test_parse_formats():
    assert parse_formats("md,json") == ["md", "json"]
    assert parse_formats(" JSON , md, json") == ["json", "md"]
    assert parse_formats(None) == []
    with pytest.raises(ValueError):
        parse_formats("md,pdf")


# ---------------------------------------------------------------------------
# Fix suggestions
# ---------------------------------------------------------------------------
def test_logs_json_has_suggestions(logs_reports):
    report = json.loads(logs_reports[1])
    assert all({"action", "reason", "example"} <= set(f["suggestion"]) for f in report["findings"])
    suggestions = report["suggestions"]
    assert sum(g["count"] for g in suggestions["by_action"]) == len(report["findings"])
    fixes = " ".join(t["fix"] for t in suggestions["template_fixes"])
    assert "`aadhaar=`" in fixes and "`phone=`" in fixes
    assert any("PII filter" in line for line in suggestions["scan_level"])


def test_db_json_has_ingestion_advice(db_reports):
    report = json.loads(db_reports[1])
    assert report["suggestions"]["template_fixes"] == []
    assert any("support_docs" in line and "redaction step" in line for line in report["suggestions"]["scan_level"])
    assert {f["suggestion"]["action"] for f in report["findings"]} >= {"remove", "mask", "pseudonymise"}


def test_markdown_has_how_to_fix(logs_reports, db_reports):
    for md in (logs_reports[0], db_reports[0]):
        assert "## How to fix" in md
        assert "| Suggested fix | Example |" in md  # the last two columns of the Findings table
    assert "### Template fixes" in logs_reports[0]


def test_no_suggestions_flag_removes_them(tmp_path):
    args = ["scan-logs", str(FIXTURES / "prompts.jsonl"), "--no-ner", "--no-suggestions"]
    args += ["--report", "md,json", "--out", str(tmp_path), "--fail-on", "none"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    report = json.loads(_written(tmp_path, "json"))
    assert "suggestions" not in report
    assert all("suggestion" not in f for f in report["findings"])
    assert report["metadata"]["flags"]["suggestions"] is False
    assert "How to fix" not in _written(tmp_path, "md")
    assert "How to fix" not in result.output
