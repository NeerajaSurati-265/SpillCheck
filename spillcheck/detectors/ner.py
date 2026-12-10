"""Names and addresses via Microsoft Presidio + spaCy (fully local).

Regexes can't find names or addresses, so we use a statistical NER model.
Presidio wraps spaCy; ``en_core_web_sm`` runs on the CPU and nothing leaves
the machine.

Design note: Presidio ships its own recognizers for Indian IDs (IN_AADHAAR,
IN_PAN, ...) plus email, phone and credit cards. We deliberately restrict
Presidio to PERSON and LOCATION and use our own checksum detectors
(india.py, common.py) for everything structured. That gives us control (we
decide the exact patterns and boundaries), explainability (every structured
finding can be traced to a regex + checksum we wrote) and test coverage (our
unit tests pin the behaviour; a Presidio upgrade can't silently change it).

If the spaCy model isn't installed we log ONE warning and return no findings
instead of crashing, so regex detection still works.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache

from spillcheck.detectors.finding import Finding

logger = logging.getLogger(__name__)

SPACY_MODEL = "en_core_web_sm"

# Presidio entity -> SpillCheck type. spaCy's place labels (GPE/LOC/FAC)
# arrive from Presidio as LOCATION; we report them as ADDRESS.
ENTITY_MAP = {"PERSON": "PERSON", "LOCATION": "ADDRESS"}


@lru_cache(maxsize=1)
def get_analyzer():
    """Build the Presidio AnalyzerEngine once, or return None if the model is missing.

    ``lru_cache`` makes this a lazy singleton: loading spaCy takes about a
    second, and the missing-model warning is logged only once.
    """
    import spacy

    # Check first: if the model is missing, Presidio would try to download it,
    # which would break our "nothing leaves the machine" promise.
    if not spacy.util.is_package(SPACY_MODEL):
        logger.warning(
            "spaCy model '%s' is not installed; PERSON/ADDRESS detection is disabled. "
            "Install it with: python -m spacy download %s",
            SPACY_MODEL,
            SPACY_MODEL,
        )
        return None

    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": SPACY_MODEL}],
        }
    )
    return AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])


# Domain words the small spaCy model sometimes mistakes for names.
NOT_A_NAME = {"aadhaar", "aadhar", "pan", "kyc", "ifsc", "upi", "uid"}

# ID-shaped tokens such as "ORD-2023" or "TCK-94136" are references, not places.
ID_LIKE_RE = re.compile(r"\b[A-Z]{2,}-\d+")


def _is_noise(finding: Finding) -> bool:
    """Deterministic sanity checks that drop obvious NER mistakes.

    - A person's name never contains digits ("Order ORD-2023-65108").
    - An all-caps single word is an acronym ("KYC"), not a name.
    - Known domain words ("Aadhaar") are not names.
    - An ID-shaped token ("ORD-2023") is not an address.
    """
    value = finding.value.strip()
    if finding.type == "PERSON":
        return (
            any(ch.isdigit() for ch in value)
            or (value.isupper() and " " not in value)
            or value.lower() in NOT_A_NAME
        )
    if finding.type == "ADDRESS":
        return bool(ID_LIKE_RE.search(value))
    return False


def _join_adjacent(findings: list[Finding], text: str) -> list[Finding]:
    """Join same-type findings separated only by commas/spaces/hyphens.

    spaCy often splits an address into pieces ("MG Road", "Pune"); one ADDRESS
    finding is more useful in a report than three fragments.
    """
    joined: list[Finding] = []
    for f in sorted(findings, key=lambda f: f.start):
        prev = joined[-1] if joined else None
        gap = text[prev.end : f.start] if prev else None
        if prev and prev.type == f.type == "ADDRESS" and gap is not None and re.fullmatch(r"[ ,\-]*", gap):
            joined[-1] = Finding(
                "ADDRESS",
                text[prev.start : f.end],
                prev.start,
                f.end,
                max(prev.confidence, f.confidence),
                prev.detector,
            )
        else:
            joined.append(f)
    return joined


def detect_names_addresses(text: str) -> list[Finding]:
    """Return PERSON and ADDRESS findings, or [] if NER is unavailable."""
    analyzer = get_analyzer()
    if analyzer is None:
        return []
    results = analyzer.analyze(text=text, language="en", entities=list(ENTITY_MAP))
    findings = [
        Finding(
            ENTITY_MAP[r.entity_type],
            text[r.start : r.end],
            r.start,
            r.end,
            round(float(r.score), 2),
            "ner.presidio",
        )
        for r in results
    ]
    findings = [f for f in findings if not _is_noise(f)]
    return _join_adjacent(findings, text)
