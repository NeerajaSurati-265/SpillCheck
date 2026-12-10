"""Turn scan results into one plain, JSON-ready report dict.

Every output (terminal tables, Markdown, JSON) is rendered from this dict,
and this is the ONLY place that reads raw ``Finding.value``s: each one goes
through ``mask`` here, before it is put in the dict. So no renderer can leak
a raw value, even by mistake. (The audit tool must not become the leak.)

Report shape (both commands)::

    {
      "tool": "spillcheck", "version": "0.1.0", "report_type": "scan-db" | "scan-logs",
      "metadata": {"command", "target", "started_at", "duration_seconds", "flags"},
      "summary":  {... counts ..., "findings": N, "by_risk": {"High": n, "Medium": n, "Low": n}},
      "risk_by_type": {"AADHAAR": {"High": n, "Medium": n, "Low": n}, ...},
      "findings": [{... location ..., "type", "value_masked", "confidence", "risk",
                    "suggestion": {"action", "reason", "example"}}, ...],
      "suggestions": {"by_action": [...], "template_fixes": [...], "scan_level": [...]},
    }

``scan-logs`` reports also have ``summary.by_origin`` and ``template_leaks``.
With ``--no-suggestions`` the per-finding ``suggestion`` and the top-level
``suggestions`` are left out.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from spillcheck import __version__
from spillcheck.fixes.suggest import (
    Pseudonymiser,
    SuggestContext,
    ingestion_advice,
    suggest,
    summarise,
    template_fix,
)
from spillcheck.logs.scan import LogScanResult
from spillcheck.report.masking import mask
from spillcheck.scan import ScanResult
from spillcheck.scoring import RISK_LEVELS, risk_level

ORIGINS = ("user", "template", "model_output", "other")


@dataclass
class ScanContext:
    """What was scanned and how: becomes the report's metadata and drives scoring."""

    command: str  # e.g. "scan-db chroma"
    target: str  # path that was scanned
    exposure: str = "public"
    llm: str = "external"
    flags: dict = field(default_factory=dict)  # every CLI option, for the metadata block
    custom_severities: dict[str, str] = field(default_factory=dict)
    custom_fix_actions: dict[str, str] = field(default_factory=dict)
    suggestions: bool = True  # False with --no-suggestions
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _metadata(ctx: ScanContext) -> dict:
    finished = datetime.now(timezone.utc)
    return {
        "command": ctx.command,
        "target": ctx.target,
        "started_at": ctx.started_at.isoformat(timespec="seconds"),
        "duration_seconds": round((finished - ctx.started_at).total_seconds(), 1),
        "flags": {"exposure": ctx.exposure, "llm": ctx.llm, "suggestions": ctx.suggestions, **ctx.flags},
    }


def _sort_by_risk(findings: list[dict]) -> list[dict]:
    """Highest risk first, then highest confidence."""
    return sorted(findings, key=lambda f: (-RISK_LEVELS.index(f["risk"]), -f["confidence"]))


def _risk_counts(findings: list[dict]) -> tuple[dict, dict]:
    """(totals per level, per-type counts per level), with every level present (0 if none)."""
    by_risk = {level: 0 for level in reversed(RISK_LEVELS)}
    by_type: dict[str, dict[str, int]] = {}
    for f in findings:
        by_risk[f["risk"]] += 1
        row = by_type.setdefault(f["type"], {level: 0 for level in reversed(RISK_LEVELS)})
        row[f["risk"]] += 1
    return by_risk, dict(sorted(by_type.items()))


def _base(report_type: str, ctx: ScanContext, summary: dict, findings: list[dict]) -> dict:
    findings = _sort_by_risk(findings)
    by_risk, by_type = _risk_counts(findings)
    summary["findings"] = len(findings)
    summary["by_risk"] = by_risk
    return {
        "tool": "spillcheck",
        "version": __version__,
        "report_type": report_type,
        "metadata": _metadata(ctx),
        "summary": summary,
        "risk_by_type": by_type,
        "findings": findings,
    }


def build_db_report(result: ScanResult, ctx: ScanContext) -> dict:
    """Report for ``scan-db``: one finding per (chunk, field, span)."""
    findings = []
    pseudonyms = Pseudonymiser()  # one per report: same name -> same PERSON_n across chunks
    for cf in result.findings:
        f = cf.finding
        context = SuggestContext(
            f"{cf.collection}/{cf.chunk_id}/{cf.field}",
            custom_actions=ctx.custom_fix_actions,
            pseudonyms=pseudonyms,
        )
        findings.append(
            {
                "collection": cf.collection,
                "chunk_id": cf.chunk_id,
                "field": cf.field,
                "type": f.type,
                "value_masked": mask(f.type, f.value),
                "confidence": f.confidence,
                "detector": f.detector,
                "risk": risk_level(f.type, ctx.exposure, ctx.llm, custom_severities=ctx.custom_severities),
                **_suggestion_field(f, context, ctx),
            }
        )

    collections = [
        {
            "name": name,
            "chunks_scanned": s.chunks_scanned,
            "chunks_with_pii": s.chunks_with_pii,
            "by_type": dict(s.by_type.most_common()),
        }
        for name, s in result.summaries.items()
    ]
    summary = {
        "chunks_scanned": sum(c["chunks_scanned"] for c in collections),
        "chunks_with_pii": sum(c["chunks_with_pii"] for c in collections),
        "collections": collections,
    }
    report = _base("scan-db", ctx, summary, findings)
    if ctx.suggestions:
        advice = [
            ingestion_advice(c["name"], c["chunks_with_pii"], c["chunks_scanned"], "chunks") for c in collections
        ]
        report["suggestions"] = _suggestions_section(report, advice)
    return report


def build_logs_report(result: LogScanResult, ctx: ScanContext) -> dict:
    """Report for ``scan-logs``: findings carry their origin; template PII is bumped one level."""
    findings = []
    pseudonyms = Pseudonymiser()
    for lf in result.findings:
        f = lf.finding
        context = SuggestContext(
            f"{lf.record_id}/messages[{lf.message_index}]",
            origin=lf.origin,
            snippet=lf.snippet,
            custom_actions=ctx.custom_fix_actions,
            pseudonyms=pseudonyms,
        )
        findings.append(
            {
                "record_id": lf.record_id,
                "message_index": lf.message_index,
                "role": lf.role,
                "origin": lf.origin,
                "snippet": lf.snippet,
                "type": f.type,
                "value_masked": mask(f.type, f.value),
                "confidence": f.confidence,
                "detector": f.detector,
                "risk": risk_level(
                    f.type,
                    ctx.exposure,
                    ctx.llm,
                    template=lf.origin == "template",
                    custom_severities=ctx.custom_severities,
                ),
                **_suggestion_field(f, context, ctx),
            }
        )

    by_origin: dict[str, dict[str, int]] = {}
    for (origin, pii_type), count in sorted(result.by_origin.items(), key=lambda item: item[0][1]):
        by_origin.setdefault(pii_type, {o: 0 for o in ORIGINS})[origin] = count

    summary = {
        "records_scanned": result.records_scanned,
        "records_with_pii": result.records_with_pii,
        "by_origin": dict(sorted(by_origin.items())),
    }
    report = _base("scan-logs", ctx, summary, findings)
    report["template_leaks"] = [
        {
            "snippet": leak.snippet,
            "pii_type": leak.pii_type,
            "records_affected": len(leak.records),
            "example_masked": leak.example_masked,
        }
        for leak in result.template_leaks
    ]
    if ctx.suggestions:
        name = Path(ctx.target).name
        advice = [ingestion_advice(name, result.records_with_pii, result.records_scanned, "records")]
        report["suggestions"] = _suggestions_section(report, advice)
    return report


def _suggestion_field(finding, context: SuggestContext, ctx: ScanContext) -> dict:
    """{"suggestion": {...}} for one finding, or {} with --no-suggestions."""
    if not ctx.suggestions:
        return {}
    s = suggest(finding, context)
    return {"suggestion": {"action": s.action, "reason": s.reason, "example": s.example}}


def _suggestions_section(report: dict, advice: list[str | None]) -> dict:
    """Top-level "How to fix": actions with counts, one fix per template slot, scan-level advice."""
    template_fixes = [
        {
            "snippet": leak["snippet"],
            "pii_type": leak["pii_type"],
            "records_affected": leak["records_affected"],
            "fix": template_fix(leak["snippet"], leak["pii_type"]),
        }
        for leak in report.get("template_leaks", [])
    ]
    return {
        "by_action": summarise(report["findings"]),
        "template_fixes": template_fixes,
        "scan_level": [line for line in advice if line],
    }


def highest_risk(report: dict) -> str | None:
    """"High" / "Medium" / "Low", or None when there are no findings."""
    for level in reversed(RISK_LEVELS):
        if report["summary"]["by_risk"][level]:
            return level
    return None
