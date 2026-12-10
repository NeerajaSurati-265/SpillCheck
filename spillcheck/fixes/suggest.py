"""Rule-based fix suggestions: what to do about each finding (no data is changed).

One table, ``RULES``, maps each PII type to an action. The action depends on
whether the value is still *useful* once it is in a vector DB or a prompt:

* ``remove``: Aadhaar, PAN, card. A chatbot never needs to answer with these
  numbers, and a partial number is no more useful than none.
* ``mask``: phone, email. Keep the last digits / the domain so the chunk still
  reads like "the customer gave a Gmail address", which helps retrieval.
* ``pseudonymise``: names. Replace each person with a stable placeholder
  (``PERSON_1``) so "PERSON_1 asked for a refund; PERSON_1 later called back"
  still reads naturally and links the same person across chunks.
* ``generalise``: addresses. City/state level keeps the useful part ("a
  customer in Pune") and drops the part that locates a house.
* ``keep or mask``: IFSC identifies a bank branch, not a person.
* ``fix template``: PII the app's own prompt template injects. The fix is one
  code change in the template, not a data clean-up.

Leak rule for examples: an example is built ONLY from the masked value
(``masking.mask``) and fixed placeholders, never from the raw value. So
"before -> after" together can never reveal more than the display mask.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from spillcheck.detectors.engine import FIX_ACTIONS as CUSTOM_ACTIONS  # noqa: F401  (re-exported)
from spillcheck.detectors.finding import Finding
from spillcheck.report.masking import mask

DEFAULT_CUSTOM_ACTION = "mask"

# A collection (or log file) where more than this share of chunks has PII gets
# one scan-level piece of advice: fix it at ingestion, not finding by finding.
INGESTION_THRESHOLD = 0.10


@dataclass(frozen=True)
class Rule:
    action: str
    reason: str


# ---------------------------------------------------------------------------
# The rules table: the ONE place per-type actions live.
# ---------------------------------------------------------------------------
RULES: dict[str, Rule] = {
    "AADHAAR": Rule("remove", "IDs never need to be in a vector DB or prompt; remove them."),
    "PAN": Rule("remove", "IDs never need to be in a vector DB or prompt; remove them."),
    "CREDIT_CARD": Rule("remove", "Card numbers never need to be in a vector DB or prompt; remove them."),
    "PHONE_IN": Rule("mask", "Mask to the last digits; the chunk stays useful for retrieval."),
    "EMAIL": Rule("mask", "Mask the mailbox, keep the domain; the chunk stays useful for retrieval."),
    "PERSON": Rule("pseudonymise", "Replace with a stable placeholder so answers still read naturally."),
    "ADDRESS": Rule("generalise", "Keep only city/state; drop the street and PIN code."),
    "IFSC": Rule("keep or mask", "Low risk: a bank branch code, not a person. Mask if stored next to account numbers."),
}

# One-line "why" per action, for the grouped "How to fix" summary (types in a group can differ).
ACTION_SUMMARY = {
    "fix template": "The app's prompt template injects it: one code change per slot (listed below).",
    "remove": "IDs and card numbers never need to be in a vector DB or prompt.",
    "mask": "Keep only what the mask shows; the text stays useful for retrieval.",
    "pseudonymise": "Stable placeholders (PERSON_1) keep answers readable and link mentions.",
    "generalise": "Keep city/state only; drop street and PIN code.",
    "keep or mask": "Low risk: a bank branch code, not a person.",
    "keep": "Low risk (custom rule): keep as is.",
}

CUSTOM_REASONS = {
    "remove": "Custom rule: remove this value.",
    "mask": "Custom rule: mask this value.",
    "pseudonymise": "Custom rule: replace with a stable placeholder.",
    "generalise": "Custom rule: replace with a coarser value.",
    "keep": "Custom rule: low risk, keep as is.",
}


@dataclass(frozen=True)
class Suggestion:
    """What to do about one finding. ``example`` only ever contains masked values."""

    finding_ref: str  # e.g. "support_docs/doc-0002/text" or "req-0014/messages[0]"
    action: str
    reason: str
    example: str


class Pseudonymiser:
    """Stable ``PERSON_n`` placeholders within one scan (same name -> same number).

    The raw-name -> placeholder mapping stays in memory and is never written out.
    """

    def __init__(self) -> None:
        self._ids: dict[str, int] = {}

    def placeholder(self, pii_type: str, value: str) -> str:
        key = f"{pii_type}:{' '.join(value.lower().split())}"
        if key not in self._ids:
            self._ids[key] = sum(1 for k in self._ids if k.startswith(f"{pii_type}:")) + 1
        return f"{pii_type}_{self._ids[key]}"


@dataclass
class SuggestContext:
    """Where a finding was seen, plus per-scan state."""

    finding_ref: str
    origin: str = "document"  # "document" | "user" | "template" | "model_output" | "other"
    snippet: str | None = None  # template slot, e.g. "phone={PHONE_IN}"
    custom_actions: dict[str, str] = field(default_factory=dict)
    pseudonyms: Pseudonymiser = field(default_factory=Pseudonymiser)


def _example(action: str, pii_type: str, masked: str, placeholder: str) -> str:
    """Before -> after, built from the masked value and placeholders only (see module docstring)."""
    if action in ("remove", "fix template"):
        return f"{masked} → [{pii_type}_REMOVED]"
    if action == "pseudonymise":
        return f"{masked} → {placeholder}"
    if action == "generalise":
        return f"{masked} → [CITY, STATE]"
    if action == "mask":
        return f"{masked} → keep masked as shown"
    return f"{masked} → unchanged, or masked as shown"  # "keep" / "keep or mask"


def template_label(snippet: str | None) -> str | None:
    """"phone={PHONE_IN}" -> "phone=" (the static text of the template slot)."""
    if not snippet:
        return None
    return re.sub(r"\{[A-Z_]+\}$", "", snippet).strip() or None


def template_fix(snippet: str | None, pii_type: str) -> str:
    """The code change that stops a template slot from injecting PII."""
    label = template_label(snippet)
    if label:
        return (
            f"Remove `{label}` from the system prompt; pass a customer ID and "
            "look it up server-side only if needed."
        )
    return f"Remove this {pii_type} from the system prompt template."


def suggest(finding: Finding, context: SuggestContext) -> Suggestion:
    """The fix suggestion for one finding."""
    pii_type = finding.type
    if pii_type in RULES:
        action, reason = RULES[pii_type].action, RULES[pii_type].reason
    else:
        action = context.custom_actions.get(pii_type, DEFAULT_CUSTOM_ACTION)
        reason = CUSTOM_REASONS[action]

    # Template-injected PII: the fix is in the app's code, not in the data.
    if context.origin == "template":
        action = "fix template"
        reason = template_fix(context.snippet, pii_type)

    placeholder = context.pseudonyms.placeholder(pii_type, finding.value) if action == "pseudonymise" else ""
    example = _example(action, pii_type, mask(pii_type, finding.value), placeholder)
    return Suggestion(context.finding_ref, action, reason, example)


# ---------------------------------------------------------------------------
# Scan-level summaries (work on the masked report dicts, never on raw values)
# ---------------------------------------------------------------------------
def summarise(findings: list[dict]) -> list[dict]:
    """Group per-finding suggestions by action: count, types, and one reason."""
    groups: dict[str, dict] = {}
    for f in findings:
        s = f["suggestion"]
        reason = ACTION_SUMMARY.get(s["action"], s["reason"])
        group = groups.setdefault(s["action"], {"action": s["action"], "count": 0, "types": Counter(), "reason": reason})
        group["count"] += 1
        group["types"][f["type"]] += 1
    result = sorted(groups.values(), key=lambda g: (-g["count"], g["action"]))
    for g in result:
        g["types"] = [t for t, _ in g["types"].most_common()]
    return result


def ingestion_advice(name: str, with_pii: int, scanned: int, kind: str) -> str | None:
    """One line of scan-level advice when more than INGESTION_THRESHOLD of items contain PII.

    ``kind`` is "chunks" (vector DB) or "records" (prompt logs).
    """
    if not scanned or with_pii / scanned <= INGESTION_THRESHOLD:
        return None
    share = f"{with_pii / scanned:.0%} of {kind} ({with_pii}/{scanned}) contain PII"
    if kind == "chunks":
        return f"{name}: {share}. Add a redaction step before embedding."
    return f"{name}: {share}. Add a PII filter before prompts reach the model."
