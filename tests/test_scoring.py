"""Risk scoring: severity x exposure, thresholds, template bump, custom severities."""

import pytest

from spillcheck.scoring import (
    SEVERITY,
    at_or_above,
    bump,
    exposure_points,
    level_for_score,
    risk_level,
    severity_of,
)


def test_severity_table():
    for t in ("AADHAAR", "CREDIT_CARD", "PAN"):
        assert SEVERITY[t] == "high"
    for t in ("PHONE_IN", "EMAIL", "PERSON", "ADDRESS"):
        assert SEVERITY[t] == "medium"
    assert SEVERITY["IFSC"] == "low"


def test_unknown_type_defaults_to_medium():
    assert severity_of("SOMETHING_NEW") == "medium"


def test_custom_severity_is_used():
    assert severity_of("UPI_ID", {"UPI_ID": "high"}) == "high"
    assert risk_level("UPI_ID", "internal", "local", custom_severities={"UPI_ID": "high"}) == "Medium"
    assert risk_level("UPI_ID", "internal", "local", custom_severities={"UPI_ID": "low"}) == "Low"


@pytest.mark.parametrize(
    "exposure, llm, points",
    [("internal", "local", 1), ("internal", "external", 2), ("public", "local", 2), ("public", "external", 3)],
)
def test_exposure_points(exposure, llm, points):
    assert exposure_points(exposure, llm) == points


def test_exposure_rejects_bad_values():
    with pytest.raises(ValueError):
        exposure_points("intranet", "local")
    with pytest.raises(ValueError):
        exposure_points("public", "cloud")


@pytest.mark.parametrize(
    "score, level", [(1, "Low"), (2, "Low"), (3, "Medium"), (4, "Medium"), (6, "High"), (9, "High")]
)
def test_level_for_score(score, level):
    assert level_for_score(score) == level


# The full table from the scoring.py docstring.
@pytest.mark.parametrize(
    "pii_type, exposure, llm, expected",
    [
        ("AADHAAR", "internal", "local", "Medium"),
        ("AADHAAR", "internal", "external", "High"),
        ("AADHAAR", "public", "external", "High"),
        ("PHONE_IN", "internal", "local", "Low"),
        ("PHONE_IN", "public", "local", "Medium"),
        ("PHONE_IN", "public", "external", "High"),
        ("IFSC", "internal", "local", "Low"),
        ("IFSC", "internal", "external", "Low"),
        ("IFSC", "public", "external", "Medium"),
    ],
)
def test_risk_table(pii_type, exposure, llm, expected):
    assert risk_level(pii_type, exposure, llm) == expected


def test_defaults_are_worst_case():
    assert risk_level("EMAIL") == risk_level("EMAIL", "public", "external") == "High"


def test_template_pii_goes_one_level_higher():
    assert risk_level("IFSC", "internal", "local") == "Low"
    assert risk_level("IFSC", "internal", "local", template=True) == "Medium"
    assert risk_level("PAN", "internal", "local", template=True) == "High"
    assert risk_level("PAN", "public", "external", template=True) == "High"  # High stays High


def test_bump_and_compare():
    assert bump("Low") == "Medium"
    assert bump("Medium") == "High"
    assert bump("High") == "High"
    assert at_or_above("High", "Medium")
    assert at_or_above("Medium", "Medium")
    assert not at_or_above("Low", "Medium")
