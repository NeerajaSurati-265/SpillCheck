"""Command-line entry point for SpillCheck.

Milestone 1 only exposes ``--version``. The scan-db, scan-logs and fix
commands are added in later milestones.
"""

from typing import Annotated, Optional

import typer

from spillcheck import __version__

app = typer.Typer(
    help="Audit vector databases and LLM prompt logs for personal data.",
    no_args_is_help=False,
)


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


if __name__ == "__main__":
    app()
