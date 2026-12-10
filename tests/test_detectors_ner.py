"""Smoke tests for the Presidio/spaCy wrapper (skipped if the model is absent)."""

import pytest
import spacy

from spillcheck.detectors.finding import Finding
from spillcheck.detectors.ner import _is_noise, detect_names_addresses

needs_model = pytest.mark.skipif(
    not spacy.util.is_package("en_core_web_sm"), reason="spaCy model en_core_web_sm not installed"
)


@needs_model
def test_person_detected():
    text = "Customer Tejas Kaul reports that the refund has not arrived."
    persons = [f for f in detect_names_addresses(text) if f.type == "PERSON"]
    assert [p.value for p in persons] == ["Tejas Kaul"]
    assert all(p.detector == "ner.presidio" for p in persons)


@needs_model
def test_location_reported_as_address():
    text = "She moved from Mumbai to Bengaluru last year."
    types = {f.type for f in detect_names_addresses(text)}
    assert types <= {"PERSON", "ADDRESS"}
    assert "ADDRESS" in types


@pytest.mark.parametrize(
    "type_, value, noisy",
    [
        ("PERSON", "KYC", True),
        ("PERSON", "Order ORD-2023-65108", True),
        ("PERSON", "Aadhaar", True),
        ("PERSON", "Tejas Kaul", False),
        ("ADDRESS", "ORD-2023", True),
        ("ADDRESS", "H.No. 316, Setty Road", False),
    ],
)
def test_noise_filter(type_, value, noisy):
    assert _is_noise(Finding(type_, value, 0, len(value), 0.85, "ner.presidio")) is noisy
