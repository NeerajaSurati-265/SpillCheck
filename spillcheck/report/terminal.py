"""Rich terminal tables, rendered from the report dict (see ``build.py``).

Values in the dict are already masked, so nothing here can print raw PII.
"""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

TOP_FINDINGS = 50
# Below this terminal width the findings table drops the Conf column so rows stay on one line.
NARROW_WIDTH = 100

RISK_STYLE = {"High": "bold red", "Medium": "yellow", "Low": "green"}

# Columns of the "PII by origin" table: (header, origin key in the report).
ORIGIN_COLUMNS = [("User", "user"), ("Template", "template"), ("Model output", "model_output"), ("Other", "other")]


def risk_cell(level: str) -> str:
    """A risk level wrapped in its colour, e.g. "[bold red]High[/]"."""
    return f"[{RISK_STYLE[level]}]{level}[/]"


def print_db_report(report: dict, console: Console) -> None:
    """Everything ``scan-db`` shows: summary, risk by type, top findings."""
    _print_db_summary(report, console)
    _print_risk_by_type(report, console)
    _print_findings(
        report,
        console,
        columns=[("Collection", "collection", False), ("Chunk id", "chunk_id", True), ("Field", "field", False)],
    )
    _print_verdict(report, console)


def print_logs_report(report: dict, console: Console) -> None:
    """Everything ``scan-logs`` shows: summary, PII by origin, template leaks, risk, top findings."""
    _print_log_summary(report, console)
    _print_template_leaks(report, console)
    _print_risk_by_type(report, console)
    _print_findings(
        report,
        console,
        columns=[("Record", "record_id", True), ("Msg", "message_index", False), ("Origin", "origin", False)],
    )
    _print_verdict(report, console)


# ---------------------------------------------------------------------------
# scan-db tables
# ---------------------------------------------------------------------------
def _print_db_summary(report: dict, console: Console) -> None:
    """One row per (collection, PII type), plus chunk totals per collection."""
    table = Table(title="Scan summary")
    table.add_column("Collection")
    table.add_column("PII type")
    table.add_column("Count", justify="right")

    for c in report["summary"]["collections"]:
        table.add_row(c["name"], "chunks scanned", str(c["chunks_scanned"]), style="bold")
        table.add_row(c["name"], "chunks with PII", str(c["chunks_with_pii"]), style="bold")
        for pii_type, count in c["by_type"].items():
            table.add_row(c["name"], pii_type, str(count))
    console.print(table)


# ---------------------------------------------------------------------------
# scan-logs tables
# ---------------------------------------------------------------------------
def _print_log_summary(report: dict, console: Console) -> None:
    """Record totals, then one row per PII type split by origin."""
    summary = report["summary"]
    table = Table(title="Prompt log summary")
    table.add_column("Metric")
    table.add_column("Count", justify="right")
    table.add_row("records scanned", str(summary["records_scanned"]))
    table.add_row("records with PII", str(summary["records_with_pii"]))
    console.print(table)

    if not summary["by_origin"]:
        return
    table = Table(title="PII by origin")
    table.add_column("Type")
    for header, _ in ORIGIN_COLUMNS:
        table.add_column(header, justify="right")
    table.add_column("Total", justify="right", style="bold")
    for pii_type, counts in summary["by_origin"].items():
        cells = [counts[origin] for _, origin in ORIGIN_COLUMNS]
        table.add_row(pii_type, *(str(c) for c in cells), str(sum(cells)))
    console.print(table)


def _print_template_leaks(report: dict, console: Console) -> None:
    """Each template snippet that injects PII, and how many records it affected."""
    leaks = report["template_leaks"]
    if not leaks:
        return
    table = Table(title="Template leaks (the app's own prompt template injects PII)")
    table.add_column("Snippet", no_wrap=True)
    table.add_column("PII type")
    table.add_column("Records affected", justify="right")
    table.add_column("Example (masked)")
    for leak in leaks:
        table.add_row(leak["snippet"], leak["pii_type"], str(leak["records_affected"]), leak["example_masked"])
    console.print(table)

    unlinked = sum(1 for f in report["findings"] if f["origin"] == "template" and f["snippet"] is None)
    if unlinked:
        console.print(f"{unlinked} more system-prompt finding(s) are template PII without a repeated snippet.")


# ---------------------------------------------------------------------------
# Shared tables
# ---------------------------------------------------------------------------
def _print_risk_by_type(report: dict, console: Console) -> None:
    """Per PII type: how many findings are High / Medium / Low."""
    if not report["risk_by_type"]:
        return
    flags = report["metadata"]["flags"]
    table = Table(title=f"Risk by type (exposure={flags['exposure']}, llm={flags['llm']})")
    table.add_column("Type")
    for level in RISK_STYLE:
        table.add_column(level, justify="right", style=RISK_STYLE[level])
    table.add_column("Total", justify="right", style="bold")
    for pii_type, counts in report["risk_by_type"].items():
        table.add_row(pii_type, *(str(counts[level]) for level in RISK_STYLE), str(sum(counts.values())))
    console.print(table)


def _print_findings(report: dict, console: Console, columns: list[tuple[str, str, bool]]) -> None:
    """Top findings (already sorted by risk, then confidence). Values are masked.

    ``columns`` are the location columns: (header, report key, no_wrap). IDs,
    types and masked values never wrap, so each one stays readable and
    copy-pasteable; on terminals narrower than NARROW_WIDTH the Conf column
    is dropped to make room.
    """
    findings = report["findings"]
    if not findings:
        console.print("[green]No personal data found.[/]")
        return

    show_confidence = console.width >= NARROW_WIDTH
    top = findings[:TOP_FINDINGS]
    table = Table(title=f"Findings (top {len(top)} by risk)")
    for header, _, no_wrap in columns:
        table.add_column(header, no_wrap=no_wrap)
    table.add_column("Type", no_wrap=True)
    table.add_column("Value (masked)", no_wrap=True)
    if show_confidence:
        table.add_column("Conf", justify="right")
    table.add_column("Risk")

    for f in top:
        cells = [str(f[key]) for _, key, _ in columns] + [f["type"], f["value_masked"]]
        if show_confidence:
            cells.append(f"{f['confidence']:.2f}")
        table.add_row(*cells, risk_cell(f["risk"]))
    console.print(table)

    if len(findings) > TOP_FINDINGS:
        console.print(f"Showing {TOP_FINDINGS} of {len(findings)} findings (full list in --report md,json).")


def _print_verdict(report: dict, console: Console) -> None:
    """One line: totals per risk level."""
    by_risk = report["summary"]["by_risk"]
    parts = [f"{risk_cell(level)}: {by_risk[level]}" for level in RISK_STYLE]
    console.print(f"Risk totals: {'  '.join(parts)}")
