"""Command-line entry point for SpillCheck.

Commands: ``scan-db chroma``, ``scan-logs`` and ``evaluate`` (dev). ``fix``
comes in a later milestone.

Exit codes (CI-friendly):
    0  no finding at or above the ``--fail-on`` level (default: high)
    1  at least one such finding
    2  usage or input error (bad path, bad log file, unknown report format)
"""

from enum import Enum
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from spillcheck import __version__
from spillcheck.connectors.base import ConnectorError
from spillcheck.connectors.chroma import ChromaConnector
from spillcheck.detectors.engine import load_rules
from spillcheck.evaluate import FILES, evaluate, to_markdown
from spillcheck.logs import READERS, LogFormatError, read_logs
from spillcheck.logs.scan import DEFAULT_MIN_RECORDS, scan_records
from spillcheck.report import DEFAULT_OUT_DIR, parse_formats, write_reports
from spillcheck.report.build import ScanContext, build_db_report, build_logs_report, highest_risk
from spillcheck.report.terminal import print_db_report, print_logs_report
from spillcheck.scan import scan_connector
from spillcheck.scoring import at_or_above

app = typer.Typer(
    help="Audit vector databases and LLM prompt logs for personal data.",
    no_args_is_help=False,
)
scan_db_app = typer.Typer(help="Scan a vector database for personal data.", no_args_is_help=True)
app.add_typer(scan_db_app, name="scan-db")

console = Console()


class Exposure(str, Enum):
    public = "public"
    internal = "internal"


class Llm(str, Enum):
    external = "external"
    local = "local"


class FailOn(str, Enum):
    high = "high"
    medium = "medium"
    none = "none"


# Options shared by both scan commands. Defaults assume the worst case (public chatbot, external LLM).
ExposureOpt = Annotated[
    Exposure, typer.Option("--exposure", help="public = public chatbot, internal = internal tool.")
]
LlmOpt = Annotated[Llm, typer.Option("--llm", help="external = prompts go to a model provider, local = own model.")]
ReportOpt = Annotated[
    Optional[str], typer.Option("--report", help="Also write report files: md, json or md,json.")
]
OutOpt = Annotated[Path, typer.Option("--out", help="Directory for report files.")]
FailOnOpt = Annotated[
    FailOn, typer.Option("--fail-on", help="Exit 1 if any finding is at/above this risk (none = always exit 0).")
]
RulesOpt = Annotated[
    Optional[Path], typer.Option("--rules", help="Custom PII rules YAML (see pii_rules.example.yaml).")
]
NoSuggestionsOpt = Annotated[
    bool, typer.Option("--no-suggestions", help="Hide fix suggestions (compact output and reports).")
]
NoNerOpt = Annotated[
    bool, typer.Option("--no-ner", help="Skip name/address detection (NER). Much faster; regex + checksums only.")
]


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


def _fail(message: str) -> None:
    """Print a friendly error (no traceback) and exit with code 2."""
    console.print(f"[bold red]Error:[/] {message}")
    raise typer.Exit(2)


def _prepare(report: Optional[str], rules: Optional[Path]):
    """Validate --report and load --rules up front, before a long scan starts."""
    if rules and not rules.is_file():
        _fail(f"Rules file does not exist: {rules}")
    try:
        formats = parse_formats(report)
        custom_rules = load_rules(rules) if rules else []
    except ValueError as exc:
        _fail(str(exc))
    return formats, custom_rules


def _progress(label: str) -> Progress:
    return Progress(
        TextColumn(label),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )


def _finish(report: dict, formats: list[str], out: Path, fail_on: FailOn) -> None:
    """Write report files, then exit 1 if any finding reaches the --fail-on level."""
    for path in write_reports(report, formats, out):
        console.print(f"Report written: {path}")

    top = highest_risk(report)
    if fail_on is not FailOn.none and top is not None and at_or_above(top, fail_on.value.capitalize()):
        console.print(f"[bold red]{top}-risk findings present (--fail-on {fail_on.value}): exit code 1.[/]")
        raise typer.Exit(1)


@scan_db_app.command("chroma")
def scan_db_chroma(
    path: Annotated[Path, typer.Option("--path", help="Chroma persist directory.")],
    collection: Annotated[
        Optional[str], typer.Option("--collection", help="Scan only this collection (default: all).")
    ] = None,
    batch_size: Annotated[int, typer.Option("--batch-size", min=1, help="Records read per batch.")] = 500,
    no_ner: NoNerOpt = False,
    exposure: ExposureOpt = Exposure.public,
    llm: LlmOpt = Llm.external,
    report: ReportOpt = None,
    out: OutOpt = DEFAULT_OUT_DIR,
    fail_on: FailOnOpt = FailOn.high,
    rules: RulesOpt = None,
    no_suggestions: NoSuggestionsOpt = False,
) -> None:
    """Scan the stored text and metadata of a Chroma database."""
    formats, custom_rules = _prepare(report, rules)
    ctx = ScanContext(
        command="scan-db chroma",
        target=str(path),
        exposure=exposure.value,
        llm=llm.value,
        flags={"collection": collection, "ner": not no_ner, "rules": str(rules) if rules else None},
        custom_severities={r.name: r.severity for r in custom_rules},
        custom_fix_actions={r.name: r.fix for r in custom_rules},
        suggestions=not no_suggestions,
    )
    try:
        connector = ChromaConnector(path, collection)
    except ConnectorError as exc:
        _fail(str(exc))

    with _progress("Scanning chunks") as progress:
        task = progress.add_task("scan", total=connector.count())
        result = scan_connector(
            connector, batch_size, on_chunk=lambda: progress.advance(task), use_ner=not no_ner, rules=custom_rules
        )

    scan_report = build_db_report(result, ctx)
    print_db_report(scan_report, console)
    _finish(scan_report, formats, out, fail_on)


@app.command("scan-logs")
def scan_logs(
    path: Annotated[Path, typer.Argument(help="Prompt log file (.jsonl or .json).")],
    fmt: Annotated[
        Optional[str],
        typer.Option("--format", help=f"Log format: {'|'.join(READERS)} (default: infer from the file)."),
    ] = None,
    no_ner: NoNerOpt = False,
    min_records: Annotated[
        int,
        typer.Option("--min-records", min=2, help="Records a snippet must appear in to count as a template slot."),
    ] = DEFAULT_MIN_RECORDS,
    exposure: ExposureOpt = Exposure.public,
    llm: LlmOpt = Llm.external,
    report: ReportOpt = None,
    out: OutOpt = DEFAULT_OUT_DIR,
    fail_on: FailOnOpt = FailOn.high,
    rules: RulesOpt = None,
    no_suggestions: NoSuggestionsOpt = False,
) -> None:
    """Scan LLM prompt logs; split PII typed by users from PII injected by the app's template."""
    formats, custom_rules = _prepare(report, rules)
    ctx = ScanContext(
        command="scan-logs",
        target=str(path),
        exposure=exposure.value,
        llm=llm.value,
        flags={"format": fmt, "ner": not no_ner, "min_records": min_records, "rules": str(rules) if rules else None},
        custom_severities={r.name: r.severity for r in custom_rules},
        custom_fix_actions={r.name: r.fix for r in custom_rules},
        suggestions=not no_suggestions,
    )
    try:
        records = list(read_logs(path, fmt))  # read all first: the cross-record rule needs every record
    except LogFormatError as exc:
        _fail(str(exc))

    with _progress("Scanning records") as progress:
        task = progress.add_task("scan", total=len(records))
        result = scan_records(
            records,
            use_ner=not no_ner,
            min_records=min_records,
            on_record=lambda: progress.advance(task),
            rules=custom_rules,
        )

    scan_report = build_logs_report(result, ctx)
    print_logs_report(scan_report, console)
    _finish(scan_report, formats, out, fail_on)


@app.command("evaluate")
def evaluate_cmd(
    fixtures: Annotated[
        Path, typer.Option("--fixtures", help="Directory with documents.jsonl, prompts.jsonl, ground_truth.jsonl.")
    ] = Path("tests/fixtures"),
    output: Annotated[Path, typer.Option("--output", help="Where to write the Markdown table.")] = Path(
        "docs/accuracy.md"
    ),
    no_ner: NoNerOpt = False,
) -> None:
    """(Dev) Precision / recall / F1 per PII type on the fixtures vs ground_truth.jsonl."""
    if not (fixtures / "ground_truth.jsonl").is_file():
        _fail(f"No ground_truth.jsonl in {fixtures}. Run from the repo root, or: python tests/fixtures/generate.py")

    with console.status("Running detection on the fixtures..."):
        scores = evaluate(fixtures, FILES, use_ner=not no_ner)

    table = Table(title=f"Detection accuracy ({', '.join(FILES)})")
    for column in ("Type", "Precision", "Recall", "F1", "TP", "FP", "Found / Total"):
        table.add_column(column, justify="left" if column == "Type" else "right")
    for pii_type, s in scores.items():
        table.add_row(
            pii_type,
            f"{s.precision:.2f}",
            f"{s.recall:.2f}",
            f"{s.f1:.2f}",
            str(s.tp),
            str(s.fp),
            f"{s.found} / {s.total}",
            style="bold" if pii_type == "ALL" else None,
        )
    console.print(table)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(to_markdown(scores, FILES, use_ner=not no_ner), encoding="utf-8")
    console.print(f"Written: {output}")


if __name__ == "__main__":
    app()
