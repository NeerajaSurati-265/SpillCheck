"""Markdown report, rendered from the report dict (values already masked)."""

from __future__ import annotations

RISK_LEVELS_DESC = ("High", "Medium", "Low")
RISK_ICON = {"High": "🔴", "Medium": "🟠", "Low": "🟢"}


def _cell(value) -> str:
    """A table cell: code-formatted (so masks like ``r***@x`` aren't read as *italics*) with pipes escaped."""
    if value is None or value == "":
        return ""
    return "`" + str(value).replace("|", "\\|").replace("`", "'") + "`"


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return lines


def to_markdown(report: dict) -> str:
    """Render a full report: metadata, summary, risk by type, (template leaks), findings."""
    meta = report["metadata"]
    summary = report["summary"]
    lines = [
        f"# SpillCheck report: `{meta['command']}`",
        "",
        "All values in this report are masked. SpillCheck never writes raw personal data.",
        "",
        "## Scan metadata",
        "",
        f"- **Target:** `{meta['target']}`",
        f"- **Started:** {meta['started_at']} (took {meta['duration_seconds']} s)",
        "- **Flags:** " + ", ".join(f"`{k}={v}`" for k, v in meta["flags"].items() if v is not None),
        f"- **Tool:** spillcheck {report['version']}",
        "",
        "## Summary",
        "",
    ]

    if report["report_type"] == "scan-db":
        lines += [
            f"- Chunks scanned: **{summary['chunks_scanned']}**",
            f"- Chunks with PII: **{summary['chunks_with_pii']}**",
        ]
    else:
        lines += [
            f"- Records scanned: **{summary['records_scanned']}**",
            f"- Records with PII: **{summary['records_with_pii']}**",
        ]
    lines.append(f"- Findings: **{summary['findings']}**")
    lines += [f"- {RISK_ICON[level]} {level}: **{summary['by_risk'][level]}**" for level in RISK_LEVELS_DESC]
    lines.append("")

    if report["risk_by_type"]:
        lines += ["## Risk by PII type", ""]
        rows = [
            [t, *(counts[level] for level in RISK_LEVELS_DESC), sum(counts.values())]
            for t, counts in report["risk_by_type"].items()
        ]
        lines += _table(["Type", *RISK_LEVELS_DESC, "Total"], rows) + [""]

    if report["report_type"] == "scan-logs":
        lines += _logs_sections(report)

    show_fix = "suggestions" in report  # left out with --no-suggestions
    lines += ["## Findings", ""]
    if not report["findings"]:
        lines.append("No personal data found.")
    elif report["report_type"] == "scan-db":
        rows = [
            [
                f"{RISK_ICON[f['risk']]} {f['risk']}",
                f["type"],
                _cell(f["value_masked"]),
                f"{f['confidence']:.2f}",
                _cell(f["collection"]),
                _cell(f["chunk_id"]),
                _cell(f["field"]),
                *_fix_cells(f, show_fix),
            ]
            for f in report["findings"]
        ]
        headers = ["Risk", "Type", "Value (masked)", "Confidence", "Collection", "Chunk id", "Field"]
        lines += _table(headers + (["Suggested fix", "Example"] if show_fix else []), rows)
    else:
        rows = [
            [
                f"{RISK_ICON[f['risk']]} {f['risk']}",
                f["type"],
                _cell(f["value_masked"]),
                f"{f['confidence']:.2f}",
                _cell(f["record_id"]),
                f["message_index"],
                f["origin"],
                _cell(f["snippet"]),
                *_fix_cells(f, show_fix),
            ]
            for f in report["findings"]
        ]
        headers = ["Risk", "Type", "Value (masked)", "Confidence", "Record", "Msg", "Origin", "Template snippet"]
        lines += _table(headers + (["Suggested fix", "Example"] if show_fix else []), rows)
    if show_fix:
        lines += [""] + _how_to_fix_section(report["suggestions"])
    return "\n".join(lines) + "\n"


def _fix_cells(finding: dict, show_fix: bool) -> list[str]:
    """The "Suggested fix" and "Example" cells of one finding row (none with --no-suggestions)."""
    if not show_fix:
        return []
    s = finding["suggestion"]
    return [s["action"], _cell(s["example"])]


def _how_to_fix_section(suggestions: dict) -> list[str]:
    """Grouped actions, template fixes and scan-level advice. Suggestions only; nothing is changed."""
    lines = ["## How to fix", "", "Suggestions only: SpillCheck has not changed any data.", ""]
    rows = [[g["action"], g["count"], ", ".join(g["types"]), g["reason"]] for g in suggestions["by_action"]]
    lines += _table(["Action", "Count", "Types", "Why"], rows) + [""]
    if suggestions["template_fixes"]:
        lines += ["### Template fixes", ""]
        lines += [
            f"- {_cell(t['snippet'])} ({t['records_affected']} records): {t['fix']}"
            for t in suggestions["template_fixes"]
        ]
        lines.append("")
    if suggestions["scan_level"]:
        lines += ["### Ingestion", ""] + [f"- {line}" for line in suggestions["scan_level"]] + [""]
    return lines


def _logs_sections(report: dict) -> list[str]:
    """PII-by-origin and template-leak tables (scan-logs only)."""
    lines = ["## PII by origin", ""]
    origins = ["user", "template", "model_output", "other"]
    rows = [[t, *(c[o] for o in origins), sum(c.values())] for t, c in report["summary"]["by_origin"].items()]
    lines += _table(["Type", "User", "Template", "Model output", "Other", "Total"], rows) + [""]

    if report["template_leaks"]:
        lines += [
            "## Template leaks",
            "",
            "The app's own prompt template injects this PII into every matching request: fix it once in code.",
            "",
        ]
        rows = [
            [_cell(leak["snippet"]), leak["pii_type"], leak["records_affected"], _cell(leak["example_masked"])]
            for leak in report["template_leaks"]
        ]
        lines += _table(["Snippet", "PII type", "Records affected", "Example (masked)"], rows) + [""]
    return lines
