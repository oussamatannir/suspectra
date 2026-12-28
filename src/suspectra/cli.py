"""The commands."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from suspectra import __version__, runner
from suspectra.cache import Cache
from suspectra.findings import Report, Severity
from suspectra.install import InstallError, State, Toolbox
from suspectra.pins import PINS, Pin
from suspectra.show import show
from suspectra.snapshot import IntakeError

app = typer.Typer(no_args_is_help=True, add_completion=False, pretty_exceptions_enable=False)

EXIT_CODES = "Exit code: 0 nothing found, 1 problems found, 2 wrong use, 3 not everything could be checked."


class Limit(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


Folder = Annotated[Path, typer.Argument(help="The folder to check.", show_default=False)]
AsJson = Annotated[bool, typer.Option("--json", help="Print the full report as JSON, for programs.")]
SaveTo = Annotated[Path | None, typer.Option("--output", "-o", help="Also save the JSON report here.")]
FailOn = Annotated[Limit, typer.Option(help="Smallest severity that gives exit code 1.")]
Fresh = Annotated[bool, typer.Option("--fresh", help="Ignore saved results and check everything again.")]


def exit_code(report: Report, limit: Severity) -> int:
    if any(f.severity.rank >= limit.rank for f in report.findings):
        return 1
    return 0 if report.complete else 3


def _run(mode: str, folder: Path, as_json: bool, output: Path | None, fail_on: Limit, fresh: bool) -> None:
    screen, errors = Console(highlight=False), Console(stderr=True, highlight=False)
    try:
        with errors.status("Checking…"):
            report = runner.scan(folder, mode, cache=Cache(enabled=not fresh))
    except IntakeError as error:
        errors.print(Text(str(error), "bold red"))
        raise typer.Exit(2) from error
    data = report.model_dump_json(indent=2)
    if output:
        output.write_text(data, "utf-8")
    if as_json:
        print(data)
    else:
        show(report, screen)
    raise typer.Exit(exit_code(report, Severity(fail_on)))


@app.command(epilog=EXIT_CODES)
def skill(
    folder: Folder,
    as_json: AsJson = False,
    output: SaveTo = None,
    fail_on: FailOn = Limit.MEDIUM,
    fresh: Fresh = False,
) -> None:
    """Is this AI skill safe to install? Reads it, without running it."""
    _run("skill", folder, as_json, output, fail_on, fresh)


@app.command(epilog=EXIT_CODES)
def scan(
    folder: Folder,
    as_json: AsJson = False,
    output: SaveTo = None,
    fail_on: FailOn = Limit.MEDIUM,
    fresh: Fresh = False,
) -> None:
    """Is my own project safe? Looks for risky code, leaked keys, old packages and weak automation."""
    _run("scan", folder, as_json, output, fail_on, fresh)


@app.command()
def doctor(
    install: Annotated[bool, typer.Option("--install", help="Download what is missing or changed.")] = False,
    as_json: AsJson = False,
) -> None:
    """Is everything installed? Lists each engine with its version, licence and state."""
    tools, errors = Toolbox(), Console(stderr=True, highlight=False)
    if install:

        def fetch_one(pin: Pin) -> None:
            if tools.state(pin) in (State.READY, State.UNSUPPORTED):
                return
            errors.print(Text(f"Installing {pin.name} {pin.version}…"))
            try:
                tools.install(pin)
            except (InstallError, OSError) as error:
                errors.print(Text(f"  {pin.name}: {error}", "bold red"))

        with ThreadPoolExecutor(3) as pool:
            list(pool.map(fetch_one, PINS))
    states = {pin: tools.state(pin) for pin in PINS}
    if as_json:
        rows = [
            {"name": p.name, "version": p.version, "licence": p.licence, "page": p.page, "state": s}
            for p, s in states.items()
        ]
        print(json.dumps(rows, indent=2))
    else:
        table = Table(box=None, padding=(0, 2, 0, 0))
        for heading in ("Engine", "Version", "Licence", "State", "Page"):
            table.add_column(heading)
        for pin, state in states.items():
            colour = "green" if state is State.READY else "bold red"
            table.add_row(
                pin.name, pin.version, pin.licence, Text(state, colour), pin.page.removeprefix("https://")
            )
        Console(highlight=False).print(table)
    if any(state is not State.READY for state in states.values()):
        if not install:
            errors.print("To install what is missing: suspectra doctor --install")
        raise typer.Exit(3)


def _version(wanted: bool) -> None:
    if wanted:
        print(f"suspectra {__version__}")
        raise typer.Exit


@app.callback()
def options(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show the version.")
    ] = False,
) -> None:
    """Checks AI skills and projects for security problems, and shows how sure it is about each one."""


def main() -> None:
    # Windows still gives redirected output an old alphabet that has no Arabic in it.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    app()
