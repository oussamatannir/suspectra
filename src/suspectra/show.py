"""Print a report in the terminal. Text from scanned files is always added as plain text, never as markup."""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from suspectra.findings import Finding, Report, Severity, Status

COLOURS = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
STATUS_COLOURS = {
    Status.CHECKED: "green",
    Status.PARTLY: "yellow",
    Status.NOT_CHECKED: "bold red",
    Status.NOT_NEEDED: "dim",
}


def _finding(console: Console, finding: Finding) -> None:
    engines = ", ".join(sorted({s.engine for s in finding.sources}))
    console.print()
    console.print(
        Text.assemble(
            (f" {finding.severity.upper()} ", COLOURS[finding.severity]), " ", (finding.title, "bold")
        )
    )
    where = finding.path + (f":{finding.line}" if finding.line else "")
    if where:
        console.print(Text(f"   {where}", "blue"))
    if finding.message:
        console.print(Text(f"   {finding.message}"))
    if finding.evidence:
        console.print(Text(f"   Found in the file: “{finding.evidence}”", "dim"))
    if finding.advice:
        console.print(Text(f"   What to do: {finding.advice}"))
    console.print(Text(f"   {finding.proof.capitalize()} by {engines}", "dim"))


def verdict(report: Report) -> Text:
    count = len(report.findings)
    if count:
        text = Text(f"{count} problem{'s' if count > 1 else ''} found.", "bold")
        if not report.complete:
            text.append(" There may be more: some parts were not checked.", "bold yellow")
        return text
    if not report.complete:
        return Text("Not fully checked. Nothing was found in the parts that were.", "bold yellow")
    if report.mode == "skill":
        return Text(
            "Nothing suspicious found by reading the files. They were not run, so this is not proof.", "bold"
        )
    return Text("No known problems found. A scan cannot prove that there are none.", "bold")


def show(report: Report, console: Console) -> None:
    console.print(Text(f"{report.target}: {report.files} files", "bold"))
    table = Table(box=None, padding=(0, 2, 0, 0), show_header=False)
    for engine in report.engines:
        detail = "; ".join(engine.reasons[:3])
        if len(engine.reasons) > 3:
            detail += f"; and {len(engine.reasons) - 3} more"
        if engine.cached:
            detail = "saved result, the files have not changed"
        table.add_row(
            Text(engine.engine),
            Text(engine.status, STATUS_COLOURS[engine.status]),
            Text(detail or f"{engine.seconds:.1f} s", "dim"),
        )
    console.print(table)
    for label, lines in (("Not read", report.unread), ("Note", report.notes)):
        for line in lines[:10]:
            console.print(Text(f"{label}: {line}", "yellow" if label == "Not read" else "dim"))
        if len(lines) > 10:
            console.print(Text(f"{label}: and {len(lines) - 10} more", "dim"))
    for finding in report.findings:
        _finding(console, finding)
    console.print()
    console.print(verdict(report))
