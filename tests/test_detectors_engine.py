"""Tests for the engine: overlap merging, context boost, custom rules, NER fallback."""

import logging
from pathlib import Path

import pytest

from spillcheck.detectors import ner
from spillcheck.detectors.engine import CONTEXT_BOOST, Finding, _merge_overlaps, detect, load_rules
from spillcheck.detectors.india import verhoeff_check_digit

PAYLOAD = "23456789012"
VALID_AADHAAR = PAYLOAD + str(verhoeff_check_digit(PAYLOAD))

REPO_ROOT = Path(__file__).resolve().parent.parent


def f(type_, start, end, conf=0.5, value="x"):
    return Finding(type_, value, start, end, conf, "test")


# --- Overlap merging ----------------------------------------------------------


def test_merge_aadhaar_beats_phone_even_with_lower_confidence():
    kept = _merge_overlaps([f("PHONE_IN", 2, 12, conf=1.0), f("AADHAAR", 0, 12, conf=0.9)])
    assert [k.type for k in kept] == ["AADHAAR"]


def test_merge_email_beats_person_inside_it():
    kept = _merge_overlaps([f("PERSON", 0, 9, conf=0.85), f("EMAIL", 0, 24, conf=0.95)])
    assert [k.type for k in kept] == ["EMAIL"]


def test_merge_same_type_keeps_higher_confidence():
    kept = _merge_overlaps([f("PERSON", 0, 5, conf=0.6), f("PERSON", 3, 10, conf=0.85)])
    assert [(k.start, k.confidence) for k in kept] == [(3, 0.85)]


def test_merge_keeps_non_overlapping_and_sorts_by_start():
    kept = _merge_overlaps([f("EMAIL", 20, 30), f("PAN", 0, 10)])
    assert [k.type for k in kept] == ["PAN", "EMAIL"]


# --- Context boost ------------------------------------------------------------


def _conf(text, type_):
    (finding,) = [x for x in detect(text, use_ner=False) if x.type == type_]
    return finding.confidence


def test_context_boost_applied():
    plain = _conf("Reference 9876543210 noted.", "PHONE_IN")
    boosted = _conf("Mobile number: 9876543210 noted.", "PHONE_IN")
    assert boosted == pytest.approx(plain + CONTEXT_BOOST)


def test_context_boost_only_for_matching_type():
    # "card" is a CREDIT_CARD keyword, not an AADHAAR keyword.
    assert _conf(f"card {VALID_AADHAAR}", "AADHAAR") == _conf(f"ref {VALID_AADHAAR}", "AADHAAR")


def test_context_keyword_too_far_away_is_ignored():
    far = "aadhaar" + " " * 50 + VALID_AADHAAR
    assert _conf(far, "AADHAAR") == _conf(VALID_AADHAAR, "AADHAAR")


def test_context_boost_capped_at_one():
    assert _conf("email: a.b@gmail.com", "EMAIL") <= 1.0


def test_contiguous_91_prefixed_number_is_not_a_phone():
    assert [x for x in detect("Internal ref 918146270482", use_ner=False) if x.type == "PHONE_IN"] == []


# --- Custom rules -------------------------------------------------------------


def test_custom_rules_loaded_and_detected(tmp_path):
    rules_file = tmp_path / "pii_rules.yaml"
    rules_file.write_text(
        "rules:\n"
        "  - name: EMPLOYEE_ID\n"
        "    regex: '\\bEMP-\\d{6}\\b'\n"
        "    severity: high\n"
        "    keywords: [employee]\n"
    )
    rules = load_rules(rules_file)
    assert rules[0].severity == "high"
    (finding,) = detect("Employee EMP-123456 joined", rules=rules, use_ner=False)
    assert (finding.type, finding.value, finding.detector) == ("EMPLOYEE_ID", "EMP-123456", "custom:EMPLOYEE_ID")
    assert finding.confidence == pytest.approx(0.7 + CONTEXT_BOOST)


def test_missing_rules_file_returns_empty(tmp_path):
    assert load_rules(tmp_path / "nope.yaml") == []


def test_bad_regex_in_rules_raises_clear_error(tmp_path):
    rules_file = tmp_path / "pii_rules.yaml"
    rules_file.write_text("rules:\n  - name: BROKEN\n    regex: '([a-z'\n")
    with pytest.raises(ValueError, match="BROKEN"):
        load_rules(rules_file)


def test_example_rules_file_loads():
    rules = load_rules(REPO_ROOT / "pii_rules.example.yaml")
    assert {r.name for r in rules} == {"EMPLOYEE_ID", "UPI_ID"}
    found = detect("Pay to riya@okaxis please", rules=rules, use_ner=False)
    assert [x.type for x in found] == ["UPI_ID"]


# --- NER fallback -------------------------------------------------------------


def test_ner_missing_model_warns_once_and_returns_nothing(monkeypatch, caplog):
    import spacy

    monkeypatch.setattr(spacy.util, "is_package", lambda name: False)
    ner.get_analyzer.cache_clear()
    try:
        with caplog.at_level(logging.WARNING):
            assert ner.detect_names_addresses("Customer Tejas Kaul called") == []
            assert ner.detect_names_addresses("Customer Anvi Konda called") == []
            # Regex detectors still work without NER.
            assert [x.type for x in detect("mail a.b@gmail.com")] == ["EMAIL"]
        warnings = [r for r in caplog.records if "en_core_web_sm" in r.getMessage()]
        assert len(warnings) == 1
    finally:
        ner.get_analyzer.cache_clear()  # don't leak the "no model" state to other tests
