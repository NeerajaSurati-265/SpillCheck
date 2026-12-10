"""Risk scoring: risk = PII severity x exposure.

How a finding gets its risk level
---------------------------------
1. **Severity** of the PII type (``SEVERITY`` below): how much harm a leak
   does. high = 3 points, medium = 2, low = 1.
2. **Exposure** of the system it was found in, from two CLI flags:

   * ``--exposure public|internal``: is the data behind a public chatbot
     (anyone on the internet can try to pull it out) or an internal tool?
   * ``--llm external|local``: are prompts (and the chunks a RAG app
     retrieves into them) sent to an external model provider (a third
     party that may log them) or to a model running on your own machines?

   Exposure points = 1 + 1 if public + 1 if external, so 1 to 3.
3. **Score** = severity points x exposure points (1 to 9), mapped to a level:
   6-9 High, 3-5 Medium, 1-2 Low.
4. **Template bump** (prompt logs only): PII injected by the app's own prompt
   template goes one level higher (Low -> Medium -> High), because one line
   of backend code leaks it for every customer on every request.

The full table (severity points x exposure points)::

                         internal+local  internal+external  public+external
                                         or public+local
    high   (3 points)    3 Medium        6 High             9 High
    medium (2 points)    2 Low           4 Medium           6 High
    low    (1 point)     1 Low           2 Low              3 Medium

The defaults are the worst case (public + external): an audit tool should
assume the most exposure unless told otherwise.

This module is pure functions with no I/O, so it is easy to unit-test.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Severity per PII type: the ONE place this table lives.
# ---------------------------------------------------------------------------
# high:   government IDs and payment cards; enough on their own for identity
#         theft or fraud, and named as sensitive in KYC/DPDP guidance.
# medium: contact details and identity; enable spam, phishing, profiling.
# low:    IFSC identifies a bank branch, not a person; only risky combined
#         with an account number.
SEVERITY: dict[str, str] = {
    "AADHAAR": "high",
    "CREDIT_CARD": "high",
    "PAN": "high",
    "PHONE_IN": "medium",
    "EMAIL": "medium",
    "PERSON": "medium",
    "ADDRESS": "medium",
    "IFSC": "low",
}
# Custom types (pii_rules.yaml) use their own ``severity``; anything unknown is medium.
DEFAULT_SEVERITY = "medium"

SEVERITY_POINTS = {"low": 1, "medium": 2, "high": 3}

EXPOSURE_CHOICES = ("public", "internal")
LLM_CHOICES = ("external", "local")

# Risk levels, lowest first. Their index is used to compare and bump levels.
RISK_LEVELS = ("Low", "Medium", "High")
HIGH_THRESHOLD = 6
MEDIUM_THRESHOLD = 3


def severity_of(pii_type: str, custom_severities: dict[str, str] | None = None) -> str:
    """Severity ("low" | "medium" | "high") of a PII type.

    Custom rules win over the built-in table, so a team can re-rate a type.
    """
    if custom_severities and pii_type in custom_severities:
        return custom_severities[pii_type]
    return SEVERITY.get(pii_type, DEFAULT_SEVERITY)


def exposure_points(exposure: str = "public", llm: str = "external") -> int:
    """1 (internal tool, local model) to 3 (public chatbot, external provider)."""
    if exposure not in EXPOSURE_CHOICES:
        raise ValueError(f"exposure must be one of {EXPOSURE_CHOICES}, got {exposure!r}")
    if llm not in LLM_CHOICES:
        raise ValueError(f"llm must be one of {LLM_CHOICES}, got {llm!r}")
    return 1 + (exposure == "public") + (llm == "external")


def level_for_score(score: int) -> str:
    """Map a 1-9 score to "Low" / "Medium" / "High"."""
    if score >= HIGH_THRESHOLD:
        return "High"
    if score >= MEDIUM_THRESHOLD:
        return "Medium"
    return "Low"


def bump(level: str) -> str:
    """One level higher; High stays High."""
    index = RISK_LEVELS.index(level)
    return RISK_LEVELS[min(index + 1, len(RISK_LEVELS) - 1)]


def risk_level(
    pii_type: str,
    exposure: str = "public",
    llm: str = "external",
    *,
    template: bool = False,
    custom_severities: dict[str, str] | None = None,
) -> str:
    """Risk level of one finding. See the module docstring for the rules."""
    severity = severity_of(pii_type, custom_severities)
    score = SEVERITY_POINTS[severity] * exposure_points(exposure, llm)
    level = level_for_score(score)
    return bump(level) if template else level


def at_or_above(level: str, threshold: str) -> bool:
    """True if ``level`` is at least as severe as ``threshold`` (e.g. High >= Medium)."""
    return RISK_LEVELS.index(level) >= RISK_LEVELS.index(threshold)
