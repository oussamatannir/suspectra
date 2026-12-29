"""The commands."""

import json
import os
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
from suspectra.approvals import ApprovalError, Approvals
from suspectra.cache import Cache
from suspectra.findings import Report, Severity, clean, clean_lines
from suspectra.install import InstallError, State, Toolbox
from suspectra.link import download, is_link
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
Target = Annotated[str, typer.Argument(help="The folder to check, or a GitHub link.", show_default=False)]
AsJson = Annotated[bool, typer.Option("--json", help="Print the full report as JSON, for programs.")]
SaveTo = Annotated[Path | None, typer.Option("--output", "-o", help="Also save the JSON report here.")]
FailOn = Annotated[Limit, typer.Option(help="Smallest severity that gives exit code 1.")]
Fresh = Annotated[bool, typer.Option("--fresh", help="Ignore saved results and check everything again.")]
ReportTo = Annotated[Path | None, typer.Option("--report", help="Also save an HTML replay report here.")]


def exit_code(report: Report, limit: Severity) -> int:
    if any(f.severity.rank >= limit.rank for f in report.findings):
        return 1
    return 0 if report.complete else 3


def _emit(
    report: Report, as_json: bool, output: Path | None, report_html: Path | None, fail_on: Limit
) -> None:
    if output:
        output.write_text(report.model_dump_json(indent=2), "utf-8")
    if report_html:
        from suspectra.report import render

        report_html.write_text(render(report), "utf-8")
    if as_json:
        print(report.model_dump_json(indent=2))
    else:
        show(report, Console(highlight=False))
    raise typer.Exit(exit_code(report, Severity(fail_on)))


def _run(
    mode: str,
    target: str,
    as_json: bool,
    output: Path | None,
    fail_on: Limit,
    fresh: bool,
    read_only: bool = False,
    report_html: Path | None = None,
) -> None:
    errors = Console(stderr=True, highlight=False)
    try:
        with errors.status("Checking…"):
            cache = Cache(enabled=not fresh)
            if mode == "skill" and is_link(target):
                with download(target) as got:
                    report = runner.scan(
                        got.folder, mode, cache=cache, read_only=read_only, unread=got.unread, notes=got.notes
                    )
            else:
                report = runner.scan(Path(target), mode, cache=cache, read_only=read_only)
    except IntakeError as error:
        errors.print(Text(clean_lines(error), "bold red"))
        raise typer.Exit(2) from error
    _emit(report, as_json, output, report_html, fail_on)


@app.command(epilog=EXIT_CODES)
def skill(
    target: Target,
    as_json: AsJson = False,
    output: SaveTo = None,
    fail_on: FailOn = Limit.MEDIUM,
    fresh: Fresh = False,
    report: ReportTo = None,
    read_only: Annotated[
        bool, typer.Option("--read-only", help="Only read the files; do not run them in the sealed box.")
    ] = False,
) -> None:
    """Is this AI skill safe to install? Reads it, then runs its scripts in a sealed box with fake passwords.

    The scripts never run directly on this computer. Without Docker they are not run at all.
    """
    _run("skill", target, as_json, output, fail_on, fresh, read_only, report)


@app.command(epilog=EXIT_CODES)
def scan(
    folder: Folder,
    as_json: AsJson = False,
    output: SaveTo = None,
    fail_on: FailOn = Limit.MEDIUM,
    fresh: Fresh = False,
    report: ReportTo = None,
) -> None:
    """Is my own project safe? Looks for risky code, leaked keys, old packages and weak automation."""
    _run("scan", str(folder), as_json, output, fail_on, fresh, report_html=report)


@app.command(epilog=EXIT_CODES)
def spar(
    folder: Folder,
    as_json: AsJson = False,
    output: SaveTo = None,
    fail_on: FailOn = Limit.MEDIUM,
    report: ReportTo = None,
) -> None:
    """Attack a private copy of your own app as fake users, to see which weaknesses are real.

    The app, a throwaway database and the prober all run inside Docker on an internal network, with no
    port open to this computer. The prober can reach only the app Suspectra starts; no other address.
    The folder needs a suspectra.json describing its routes and a Dockerfile. Without Docker it does nothing.
    """
    from suspectra.spar import spar as run_spar

    errors = Console(stderr=True, highlight=False)
    try:
        with errors.status("Sparring…"):
            done = run_spar(folder)
    except IntakeError as error:
        errors.print(Text(clean_lines(error), "bold red"))
        raise typer.Exit(2) from error
    _emit(done, as_json, output, report, fail_on)


@app.command()
def approve(
    folder: Folder,
    forget: Annotated[bool, typer.Option("--forget", help="Remove the approval instead.")] = False,
) -> None:
    """Remember this exact version of a skill, so you are warned if it changes later."""
    errors = Console(stderr=True, highlight=False)
    try:
        if forget:
            known = Approvals().forget(folder)
            print("Approval removed." if known else "This skill was not approved.")
            return
        count, left_out = Approvals().approve(folder)
    except (ApprovalError, IntakeError) as error:
        errors.print(Text(clean_lines(error), "bold red"))
        raise typer.Exit(2) from error
    print(f"Approved this version ({count} files). You approved it; Suspectra did not check it just now.")
    if left_out:
        print(f"Not part of the approval: {clean(left_out[0])}")


@app.command(epilog="Exit code: 0 nothing changed, 1 something changed, 2 the list cannot be read.")
def approved() -> None:
    """Are my approved skills still the same? Checks all of them at once."""
    screen, approvals = Console(highlight=False), Approvals()
    try:
        entries = approvals.all()
    except ApprovalError as error:
        Console(stderr=True, highlight=False).print(Text(clean_lines(error), "bold red"))
        raise typer.Exit(2) from error
    if not entries:
        print("You have not approved any skills yet.")
    different = False
    for place, entry in entries.items():
        problem, left_out = approvals.check(place, entry)
        different = different or bool(problem)
        state = Text("CHANGED  ", "bold red") if problem else Text("same     ", "green")
        screen.print(state + Text(clean(place, 1000)))
        if problem:
            screen.print(Text(f"         {clean(problem, 600)}"))
        if left_out:
            screen.print(Text(f"         not part of the approval: {clean(left_out, 600)}", "yellow"))
    if different:
        raise typer.Exit(1)


@app.command()
def doctor(
    install: Annotated[bool, typer.Option("--install", help="Download what is missing or changed.")] = False,
    as_json: AsJson = False,
) -> None:
    """Is everything installed? Lists each engine with its version, licence and state."""
    tools, errors = Toolbox(), Console(stderr=True, highlight=False)
    if install:

        def fetch_one(pin: Pin) -> None:
            if tools.state(pin) in (State.READY, State.UNSUPPORTED, State.NO_DOCKER, State.STOPPED):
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
    try:
        app()
    except Exception as error:
        if os.environ.get("SUSPECTRA_DEBUG"):
            raise
        # Python's own exit code for a crash is 1, which here means "problems found".
        what = clean(f"{type(error).__name__}: {error}")
        print(f"Suspectra itself stopped with an error, so nothing was decided. {what}", file=sys.stderr)
        sys.exit(3)
