"""Print a report in the terminal. Text from scanned files is always added as plain text, never as markup."""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from suspectra.findings import Finding, Proof, Report, Severity, Status
from suspectra.pins import BOX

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
    if finding.lowered:
        console.print(Text(f"   Rated lower: {finding.lowered}.", "dim"))
    for number, step in enumerate(finding.steps, 1):
        console.print(Text(f"   {number:>2}. {step}", "dim"))
    if finding.advice:
        console.print(Text(f"   What to do: {finding.advice}"))
    console.print(Text(f"   {finding.proof.capitalize()} by {engines}", "dim"))


def verdict(report: Report) -> Text:
    loud = report.serious
    notes = len(report.findings) - len(loud)
    if loud:
        sure = sum(f.proof is not Proof.SUSPECTED for f in loud)
        maybe = len(loud) - sure
        parts = [_count(sure, "problem")] if sure else []
        parts += [_count(maybe, "possible problem")] if maybe else []
        text = Text(f"{' and '.join(parts)} found.", "bold")
        if notes:
            text.append(f" Also {_count(notes, 'small note')}.", "bold")
        if not report.complete:
            text.append(" There may be more: some parts were not checked.", "bold yellow")
        return text
    calm = _calm(report)
    if notes:
        calm.append(f" See the {_count(notes, 'small note')} above.", "bold")
    return calm


def _count(number: int, what: str) -> str:
    return f"{number} {what}{'' if number == 1 else 's'}"


def _calm(report: Report) -> Text:
    if not report.complete:
        return Text("Not fully checked. Nothing serious was found in the parts that were.", "bold yellow")
    if report.mode == "skill":
        box = next((e for e in report.engines if e.engine == BOX.name), None)
        if box and box.status is Status.CHECKED:
            seen = "Nothing suspicious found in the files or in the sealed test run."
            return Text(f"{seen} A script can behave differently elsewhere, so this is not proof.", "bold")
        why = (
            "No command or script was found to run."
            if box
            else "Its scripts were not run, so this is not proof."
        )
        return Text(f"Nothing suspicious found by reading the files. {why}", "bold")
    return Text("No known problems found. A scan cannot prove that there are none.", "bold")


def show(report: Report, console: Console) -> None:
    # sparring tests a running app, not files
    files = "" if report.mode == "spar" else f": {_count(report.files, 'file')}"
    console.print(Text(report.target + files, "bold"))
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
            Text(detail or (f"{engine.seconds:.1f} s" if engine.seconds else ""), "dim"),
        )
    console.print(table)
    for label, lines in (("Not read", report.unread), ("Note", report.notes)):
        for line in lines[:10]:
            console.print(Text(f"{label}: {line}", "yellow" if label == "Not read" else "dim"))
        if len(lines) > 10:
            console.print(Text(f"{label}: and {len(lines) - 10} more", "dim"))
    for finding in report.worst_first:
        _finding(console, finding)
    console.print()
    console.print(verdict(report))
