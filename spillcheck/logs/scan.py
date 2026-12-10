"""Scan prompt logs for PII and classify where each finding came from.

Origins
-------
* ``user``: the end user typed it ("call me on 98...").
* ``template``: the app's own prompt template put it there
  ("Customer profile: name={name}, phone={phone}").
* ``model_output``: the model echoed it back in its answer.
* ``other``: tool results or unknown roles.

Why template PII is an engineering bug (not a user problem)
-----------------------------------------------------------
User-typed PII is hard to avoid: people paste their phone number into a
chat box. Template PII is different: the *backend code* fetches the
customer's profile and pastes it into the system prompt on every request,
whether or not the question needs it ("What is the refund policy?" does not
need an Aadhaar number). That means:

1. Every request ships personal data to the model provider, a third party
   that may log and retain it (a DPDP Act / GDPR data transfer the user
   never chose).
2. Anyone who can talk to the chatbot may get the model to repeat it.
3. It happens at scale: one line of template code leaks for *every*
   customer, while a user only leaks their own data.

The good news: one code change (drop the field, or send a masked or
pseudonymous ID) fixes the whole class. That's why SpillCheck reports
template leaks separately and names the template snippet responsible.

How we detect it (two rules)
----------------------------
1. Role rule: PII in a ``system``/``developer`` message is ``template``
   (end users can't write system prompts); PII in a ``user`` message is
   ``user``; ``assistant`` is ``model_output``.
2. Cross-record rule: for PII in system messages and bare prompts, take the
   static text just before it (the "snippet", e.g. ``phone=``). If the same
   snippet + PII type appears in at least ``min_records`` records with at
   least 2 different values, it's a template slot being filled per customer.
   Bare prompts (no roles) found this way are upgraded from ``user`` to
   ``template``.
   User messages are deliberately left out of rule 2: people naturally reuse
   phrases ("call me on ..."), which would look like a template.

This module has no Rich/Typer code, so the CLI, reports and tests can all
reuse it.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from spillcheck.detectors.engine import CustomRule, Finding, detect
from spillcheck.logs.record import LogRecord
from spillcheck.report.masking import mask

ORIGIN_BY_ROLE = {
    "system": "template",
    "developer": "template",  # OpenAI's newer name for system messages
    "user": "user",
    "prompt": "user",  # bare prompt string; rule 2 may upgrade it to "template"
    "assistant": "model_output",
}
# Roles whose findings take part in the cross-record (template snippet) rule.
TEMPLATE_CANDIDATE_ROLES = {"system", "developer", "prompt"}

SNIPPET_MAX_CHARS = 40
DEFAULT_MIN_RECORDS = 3


@dataclass(frozen=True)
class LogFinding:
    """A finding plus where it was found and where it came from."""

    record_id: str
    message_index: int
    role: str
    origin: str  # "user" | "template" | "model_output" | "other"
    snippet: str | None  # e.g. "Customer profile: name={PERSON}" when tied to a template slot
    finding: Finding


@dataclass
class TemplateLeak:
    """One template slot that injects PII into many records."""

    snippet: str  # display form, e.g. "phone={PHONE_IN}"
    pii_type: str
    records: set[str] = field(default_factory=set)
    example_masked: str = ""


@dataclass
class LogScanResult:
    records_scanned: int = 0
    records_with_pii: int = 0
    findings: list[LogFinding] = field(default_factory=list)
    by_origin: Counter = field(default_factory=Counter)  # (origin, pii_type) -> count
    template_leaks: list[TemplateLeak] = field(default_factory=list)


def snippet_before(text: str, start: int, prev_end: int) -> str | None:
    """The static label just before a finding, e.g. "Customer profile: name=".

    Take the text between the previous finding (or the message start) and
    this one, keep only the last clause (after the last ``.`` ``,`` ``;`` or
    newline), and cap it at ``SNIPPET_MAX_CHARS``. Returns None if empty.
    """
    gap = text[prev_end:start]
    clause = re.split(r"[.,;\n]", gap)[-1].strip()
    if len(clause) > SNIPPET_MAX_CHARS:
        clause = clause[-SNIPPET_MAX_CHARS:]
        clause = clause.split(" ", 1)[-1]  # don't start mid-word
    return clause or None


def scan_records(
    records: Iterable[LogRecord],
    use_ner: bool = True,
    min_records: int = DEFAULT_MIN_RECORDS,
    on_record: Callable[[], None] | None = None,
    rules: list[CustomRule] | None = None,
) -> LogScanResult:
    """Scan every message of every record and classify each finding's origin."""
    result = LogScanResult()
    # (label, pii_type) -> indexes into result.findings, for the cross-record rule
    candidates: dict[tuple[str, str], list[int]] = defaultdict(list)
    records_with_pii: set[str] = set()

    # Pass 1: detect + role rule.
    for record in records:
        result.records_scanned += 1
        for index, message in enumerate(record.messages):
            prev_end = 0
            for finding in detect(message.content, rules=rules, use_ner=use_ner):
                origin = ORIGIN_BY_ROLE.get(message.role, "other")
                result.findings.append(LogFinding(record.id, index, message.role, origin, None, finding))
                records_with_pii.add(record.id)
                if message.role in TEMPLATE_CANDIDATE_ROLES:
                    label = snippet_before(message.content, finding.start, prev_end)
                    if label:
                        candidates[(label, finding.type)].append(len(result.findings) - 1)
                prev_end = finding.end
        if on_record:
            on_record()

    # Pass 2: cross-record rule.
    for (label, pii_type), indexes in candidates.items():
        hits = [result.findings[i] for i in indexes]
        record_ids = {h.record_id for h in hits}
        distinct_values = {h.finding.value.strip().lower() for h in hits}
        # Same value everywhere = a hard-coded constant (e.g. a helpline number), not per-customer data.
        if len(record_ids) < min_records or len(distinct_values) < 2:
            continue
        snippet = f"{label}{{{pii_type}}}"
        for i in indexes:
            result.findings[i] = replace(result.findings[i], origin="template", snippet=snippet)
        first = hits[0].finding
        result.template_leaks.append(TemplateLeak(snippet, pii_type, record_ids, mask(first.type, first.value)))

    result.template_leaks.sort(key=lambda leak: (-len(leak.records), leak.snippet))
    result.records_with_pii = len(records_with_pii)
    result.by_origin = Counter((lf.origin, lf.finding.type) for lf in result.findings)
    return result
