"""Command-line entry point for SpillCheck.

Commands so far: ``--version``, ``scan-db chroma`` and ``scan-logs``. fix
comes in a later milestone.
"""

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from spillcheck import __version__
from spillcheck.connectors.base import ConnectorError
from spillcheck.connectors.chroma import ChromaConnector
from spillcheck.logs import READERS, LogFormatError, read_logs
from spillcheck.logs.scan import DEFAULT_MIN_RECORDS, LogScanResult, scan_records
from spillcheck.report.masking import mask
from spillcheck.scan import ScanResult, scan_connector

TOP_FINDINGS = 50

app = typer.Typer(
    help="Audit vector databases and LLM prompt logs for personal data.",
    no_args_is_help=False,
)
scan_db_app = typer.Typer(help="Scan a vector database for personal data.", no_args_is_help=True)
app.add_typer(scan_db_app, name="scan-db")

console = Console()


def _version_callback(value: bool) -> None:
    """Print the installed version and exit when --version is passed."""
    if value:
        typer.echo(f"spillcheck {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = None,
) -> None:
    """SpillCheck: find personal data in AI data stores and prompts."""
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())


@scan_db_app.command("chroma")
def scan_db_chroma(
    path: Annotated[Path, typer.Option("--path", help="Chroma persist directory.")],
    collection: Annotated[
        Optional[str], typer.Option("--collection", help="Scan only this collection (default: all).")
    ] = None,
    batch_size: Annotated[int, typer.Option("--batch-size", min=1, help="Records read per batch.")] = 500,
    no_ner: Annotated[
        bool, typer.Option("--no-ner", help="Skip name/address detection (NER). Much faster; regex + checksums only.")
    ] = False,
) -> None:
    """Scan the stored text and metadata of a Chroma database."""
    try:
        connector = ChromaConnector(path, collection)
    except ConnectorError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(2)

    total = connector.count()
    with Progress(
        TextColumn("Scanning chunks"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("scan", total=total)
        result = scan_connector(connector, batch_size, on_chunk=lambda: progress.advance(task), use_ner=not no_ner)

    _print_summary(result)
    _print_findings(result)


def _print_summary(result: ScanResult) -> None:
    """One row per (collection, PII type), plus chunk totals per collection."""
    table = Table(title="Scan summary")
    table.add_column("Collection")
    table.add_column("PII type")
    table.add_column("Count", justify="right")

    for name, summary in result.summaries.items():
        table.add_row(name, "chunks scanned", str(summary.chunks_scanned), style="bold")
        table.add_row(name, "chunks with PII", str(summary.chunks_with_pii), style="bold")
        for pii_type, count in summary.by_type.most_common():
            table.add_row(name, pii_type, str(count))
    console.print(table)


def _print_findings(result: ScanResult) -> None:
    """Top findings by confidence. Values are ALWAYS masked."""
    if not result.findings:
        console.print("[green]No personal data found.[/]")
        return

    top = sorted(result.findings, key=lambda cf: -cf.finding.confidence)[:TOP_FINDINGS]
    table = Table(title=f"Findings (top {len(top)} by confidence)")
    for column in ("Collection", "Chunk id", "Field", "Type", "Value (masked)"):
        table.add_column(column)
    table.add_column("Confidence", justify="right")

    for cf in top:
        f = cf.finding
        table.add_row(cf.collection, cf.chunk_id, cf.field, f.type, mask(f.type, f.value), f"{f.confidence:.2f}")
    console.print(table)

    if len(result.findings) > TOP_FINDINGS:
        console.print(f"Showing {TOP_FINDINGS} of {len(result.findings)} findings.")


@app.command("scan-logs")
def scan_logs(
    path: Annotated[Path, typer.Argument(help="Prompt log file (.jsonl or .json).")],
    fmt: Annotated[
        Optional[str],
        typer.Option("--format", help=f"Log format: {'|'.join(READERS)} (default: infer from the file)."),
    ] = None,
    no_ner: Annotated[
        bool, typer.Option("--no-ner", help="Skip name/address detection (NER). Much faster; regex + checksums only.")
    ] = False,
    min_records: Annotated[
        int,
        typer.Option("--min-records", min=2, help="Records a snippet must appear in to count as a template slot."),
    ] = DEFAULT_MIN_RECORDS,
) -> None:
    """Scan LLM prompt logs; split PII typed by users from PII injected by the app's template."""
    try:
        records = list(read_logs(path, fmt))  # read all first: the cross-record rule needs every record
    except LogFormatError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(2)

    with Progress(
        TextColumn("Scanning records"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("scan", total=len(records))
        result = scan_records(
            records, use_ner=not no_ner, min_records=min_records, on_record=lambda: progress.advance(task)
        )

    _print_log_summary(result)
    _print_template_leaks(result)


# Columns of the "PII by origin" table: (header, origins counted in it).
ORIGIN_COLUMNS = [
    ("User", ("user",)),
    ("Template", ("template",)),
    ("Model output", ("model_output",)),
    ("Other", ("other",)),
]


def _print_log_summary(result: LogScanResult) -> None:
    """Record totals, then one row per PII type split by origin."""
    summary = Table(title="Prompt log summary")
    summary.add_column("Metric")
    summary.add_column("Count", justify="right")
    summary.add_row("records scanned", str(result.records_scanned))
    summary.add_row("records with PII", str(result.records_with_pii))
    console.print(summary)

    if not result.findings:
        console.print("[green]No personal data found.[/]")
        return

    table = Table(title="PII by origin")
    table.add_column("Type")
    for header, _ in ORIGIN_COLUMNS:
        table.add_column(header, justify="right")
    table.add_column("Total", justify="right", style="bold")

    pii_types = sorted({pii_type for _, pii_type in result.by_origin})
    for pii_type in pii_types:
        cells = [sum(result.by_origin[(o, pii_type)] for o in origins) for _, origins in ORIGIN_COLUMNS]
        table.add_row(pii_type, *(str(c) for c in cells), str(sum(cells)))
    console.print(table)


def _print_template_leaks(result: LogScanResult) -> None:
    """Each template snippet that injects PII, and how many records it affected. Values are masked."""
    if not result.template_leaks:
        return
    table = Table(title="Template leaks (the app's own prompt template injects PII)")
    table.add_column("Snippet", no_wrap=True)
    table.add_column("PII type")
    table.add_column("Records affected", justify="right")
    table.add_column("Example (masked)")
    for leak in result.template_leaks:
        table.add_row(leak.snippet, leak.pii_type, str(len(leak.records)), leak.example_masked)
    console.print(table)

    unlinked = sum(1 for lf in result.findings if lf.origin == "template" and lf.snippet is None)
    if unlinked:
        console.print(f"{unlinked} more system-prompt finding(s) are template PII without a repeated snippet.")


if __name__ == "__main__":
    app()
