"""Fix suggestions: one per type, template slots named, examples never leak."""

import json
import re

import pytest

from spillcheck.detectors.engine import Finding, load_rules
from spillcheck.fixes.suggest import (
    INGESTION_THRESHOLD,
    RULES,
    Pseudonymiser,
    SuggestContext,
    ingestion_advice,
    suggest,
    summarise,
)
from spillcheck.report.masking import mask
from tests.conftest import FIXTURES

EXPECTED_ACTIONS = {
    "AADHAAR": "remove",
    "PAN": "remove",
    "CREDIT_CARD": "remove",
    "PHONE_IN": "mask",
    "EMAIL": "mask",
    "PERSON": "pseudonymise",
    "ADDRESS": "generalise",
    "IFSC": "keep or mask",
}


def _finding(pii_type: str, value: str) -> Finding:
    return Finding(pii_type, value, 0, len(value), 0.9, "test")


def _ground_truth() -> list[dict]:
    return [json.loads(line) for line in (FIXTURES / "ground_truth.jsonl").read_text().splitlines()]


def _example_value(pii_type: str) -> str:
    return next(r["value"] for r in _ground_truth() if r["type"] == pii_type)


# ---------------------------------------------------------------------------
# One action per type
# ---------------------------------------------------------------------------
def test_rules_table_covers_every_builtin_type():
    assert set(RULES) == set(EXPECTED_ACTIONS)


@pytest.mark.parametrize("pii_type, action", EXPECTED_ACTIONS.items())
def test_every_type_gets_its_action(pii_type, action):
    s = suggest(_finding(pii_type, _example_value(pii_type)), SuggestContext("doc-1/text"))
    assert s.action == action
    assert s.reason and s.example
    assert s.finding_ref == "doc-1/text"


def test_remove_example_uses_removed_placeholder():
    s = suggest(_finding("AADHAAR", _example_value("AADHAAR")), SuggestContext("x"))
    assert s.example.endswith("→ [AADHAAR_REMOVED]")


# ---------------------------------------------------------------------------
# Custom types
# ---------------------------------------------------------------------------
def test_custom_type_uses_fix_field_or_default_mask():
    finding = _finding("EMPLOYEE_ID", "EMP-123456")
    assert suggest(finding, SuggestContext("x", custom_actions={"EMPLOYEE_ID": "remove"})).action == "remove"
    assert suggest(finding, SuggestContext("x")).action == "mask"


def test_rules_yaml_fix_field(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text("rules:\n  - name: UPI_ID\n    regex: 'x'\n    fix: remove\n  - name: EMP\n    regex: 'y'\n")
    rules = {r.name: r.fix for r in load_rules(path)}
    assert rules == {"UPI_ID": "remove", "EMP": "mask"}


def test_rules_yaml_rejects_unknown_fix(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text("rules:\n  - name: UPI_ID\n    regex: 'x'\n    fix: shred\n")
    with pytest.raises(ValueError, match="fix must be one of"):
        load_rules(path)


# ---------------------------------------------------------------------------
# Template-injected PII
# ---------------------------------------------------------------------------
def test_template_finding_names_the_snippet():
    context = SuggestContext("req-1/messages[0]", origin="template", snippet="phone={PHONE_IN}")
    s = suggest(_finding("PHONE_IN", "+919220863536"), context)
    assert s.action == "fix template"
    assert "`phone=`" in s.reason
    assert "customer ID" in s.reason


def test_template_finding_without_snippet():
    s = suggest(_finding("AADHAAR", _example_value("AADHAAR")), SuggestContext("r", origin="template"))
    assert s.action == "fix template"
    assert "system prompt template" in s.reason


def test_user_typed_pii_gets_the_type_action():
    s = suggest(_finding("PHONE_IN", "+919220863536"), SuggestContext("r", origin="user"))
    assert s.action == "mask"


# ---------------------------------------------------------------------------
# Pseudonyms
# ---------------------------------------------------------------------------
def test_pseudonyms_are_stable_per_scan():
    p = Pseudonymiser()
    assert p.placeholder("PERSON", "Riya Shah") == "PERSON_1"
    assert p.placeholder("PERSON", "riya  shah") == "PERSON_1"  # case/space-insensitive
    assert p.placeholder("PERSON", "Arjun Rao") == "PERSON_2"
    assert p.placeholder("PERSON", "Riya Shah") == "PERSON_1"


# ---------------------------------------------------------------------------
# Examples never reveal more than the display mask
# ---------------------------------------------------------------------------
# Text that comes from SpillCheck itself, not from the value: placeholders, the arrow, fixed phrases.
STATIC = re.compile(r"\[[A-Z_, ]+\]|\b[A-Z]+_\d+\b|→|keep masked as shown|unchanged, or masked as shown")


def _revealed(text: str) -> list[str]:
    """Value characters a reader can see: alphanumerics that aren't mask X's or SpillCheck's own text."""
    return [c for c in STATIC.sub("", text) if c.isalnum() and c != "X"]


@pytest.mark.parametrize("origin", ["document", "user", "template"])
def test_examples_never_reveal_more_than_the_display_mask(origin):
    rows = _ground_truth()
    pseudonyms = Pseudonymiser()
    for row in rows:
        finding = _finding(row["type"], row["value"])
        s = suggest(finding, SuggestContext("r", origin=origin, snippet="x={T}", pseudonyms=pseudonyms))
        display = mask(row["type"], row["value"])
        # before + after together: no more value characters than the mask alone shows
        assert len(_revealed(s.example)) <= len(_revealed(display)), (row["type"], s.example)
        assert row["value"] not in s.example and row["value"] not in s.reason


def test_leak_check_catches_a_leaky_format():
    """Guard the guard: a "keep first 2 + last 2" phone after a last-4 mask reveals 6 digits and must fail."""
    display = "XXXXXX3536"
    leaky = f"{display} → 92XXXXXX36"
    assert len(_revealed(leaky)) > len(_revealed(display))


# ---------------------------------------------------------------------------
# Scan-level advice and grouping
# ---------------------------------------------------------------------------
def test_ingestion_advice_threshold():
    assert ingestion_advice("docs", 30, 100, "chunks").endswith("Add a redaction step before embedding.")
    assert ingestion_advice("docs", int(INGESTION_THRESHOLD * 100), 100, "chunks") is None  # not MORE than 10%
    assert ingestion_advice("docs", 0, 0, "chunks") is None
    assert "PII filter" in ingestion_advice("logs.jsonl", 58, 100, "records")


def test_summarise_groups_by_action():
    findings = [
        {"type": "PHONE_IN", "suggestion": {"action": "mask", "reason": "r"}},
        {"type": "EMAIL", "suggestion": {"action": "mask", "reason": "r"}},
        {"type": "AADHAAR", "suggestion": {"action": "remove", "reason": "r"}},
    ]
    groups = summarise(findings)
    assert [(g["action"], g["count"]) for g in groups] == [("mask", 2), ("remove", 1)]
    assert groups[0]["types"] == ["PHONE_IN", "EMAIL"]
