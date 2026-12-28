"""Turn a report into one self-contained HTML file: the answer first, then every problem and its proof.

Everything that came from the scanned files — titles, messages, replay steps, file names — is hostile and
is escaped before it goes into the page. The page has no JavaScript and loads nothing from the internet,
so text hidden in a scanned file cannot run here and cannot call home. Its font and style are built in.
"""

from __future__ import annotations

import base64
import html
from datetime import date
from functools import cache
from pathlib import Path

from suspectra.findings import EngineResult, Finding, Proof, Report, Severity, Status
from suspectra.show import verdict

DATA = Path(__file__).parent / "data"
MAX_LINES = 20
PROOFS = list(Proof)
MEANS = {
    Proof.SUSPECTED: "One engine says so",
    Proof.AGREED: "Several engines say so",
    Proof.PROVEN: "Suspectra made it happen",
}
LOOK_HERE_FIRST = [Status.NOT_CHECKED, Status.PARTLY, Status.CHECKED, Status.NOT_NEEDED]
ICONS = {
    Status.CHECKED: "M3.5 8.5l3 3 6-7",
    Status.PARTLY: "M8 4v5M8 12v.01",
    Status.NOT_CHECKED: "M4.5 4.5l7 7M11.5 4.5l-7 7",
    Status.NOT_NEEDED: "M4 8h8",
}
ARROW = "M4 6l4 4 4-4"
BARS = [(2, 16.6), (6, 9.8), (2, 3)]


def e(text: object) -> str:
    return html.escape(str(text))


@cache
def _style() -> str:
    font = base64.b64encode((DATA / "report-font.woff2").read_bytes()).decode()
    source = f'url(data:font/woff2;base64,{font}) format("woff2")'
    face = f'@font-face {{ font-family: "Schibsted"; font-weight: 400 800; src: {source}; }}'
    return face + "\n" + (DATA / "report.css").read_text("utf-8")


def _bars(filled: int, size: int) -> str:
    """Three bars that show how sure we are. With all three filled it is also the logo."""
    bars = "".join(
        f'<rect x="{x}" y="{y}" width="16" height="4.4" rx="1.2"{"" if i < filled else ' class="off"'}/>'
        for i, (x, y) in enumerate(BARS)
    )
    return (
        f'<svg class="mark" width="{size}" height="{size}" viewBox="0 0 24 24" fill="currentColor" '
        f'aria-hidden="true">{bars}</svg>'
    )


def _icon(path: str) -> str:
    return (
        '<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" '
        f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        f'<path d="{path}"/></svg>'
    )


def _sure(report: Report) -> bool:
    return any(f.proof is not Proof.SUSPECTED for f in report.serious)


def _band(report: Report) -> str:
    if _sure(report):
        return "problems"
    return "partial" if report.serious or not report.complete else "clean"


def _headline(report: Report) -> str:
    skill = report.mode == "skill"
    if _sure(report):
        return "Do not install this skill" if skill else "Fix these problems first"
    if report.serious:
        return "Read these parts before you install" if skill else "Check these possible problems"
    return "No warning signs" if report.complete else "Not fully checked"


def _who(finding: Finding) -> str:
    return e(f"{MEANS[finding.proof]}: {', '.join(sorted({s.engine for s in finding.sources}))}")


def _details(finding: Finding) -> str:
    where = finding.path + (f":{finding.line}" if finding.line else "")
    parts = [f'<p class="where">{e(where)}</p>'] if where else []
    if finding.message:
        parts.append(f"<p>{e(finding.message)}</p>")
    if finding.evidence:
        parts.append(f'<p class="label">Found in the file</p><pre dir="auto">{e(finding.evidence)}</pre>')
    if finding.steps:
        steps = "".join(f"<li><code>{e(step)}</code></li>" for step in finding.steps)
        parts.append(f'<p class="label">What happened</p><ol class="steps">{steps}</ol>')
    if finding.advice:
        parts.append(f'<p class="label">What to do</p><p>{e(finding.advice)}</p>')
    if finding.lowered:
        parts.append(f'<p class="quiet">Rated lower: {e(finding.lowered)}.</p>')
    return "".join(parts)


def _problem(number: int, finding: Finding) -> str:
    level = e(finding.severity)
    return (
        f'<article class="case" id="f{number}"><div class="side"><span class="tag b-{level}">{level}</span>'
        f'<div class="sure">{_bars(PROOFS.index(finding.proof) + 1, 20)}{e(finding.proof)}</div>'
        f"<p>{_who(finding)}</p></div>"
        f'<div class="txt"><h3>{e(finding.title)}</h3>{_details(finding)}</div></article>'
    )


def _note(number: int, finding: Finding) -> str:
    return (
        f'<details id="f{number}"><summary><h3>{e(finding.title)}</h3>{_icon(ARROW)}</summary>'
        f'<div class="txt">{_details(finding)}<p class="quiet">{_who(finding)}</p></div></details>'
    )


def _matrix(findings: list[tuple[int, Finding]]) -> str:
    """How bad against how sure. Each number links to the first finding it counts."""

    def cell(level: Severity, proof: Proof) -> str:
        hits = [n for n, f in findings if f.severity is level and f.proof is proof]
        if not hits:
            return '<td class="nil">0</td>'
        label = f"{len(hits)} {level}, {proof}"
        return f'<td><a class="b-{level}" href="#f{hits[0]}" aria-label="{label}">{len(hits)}</a></td>'

    head = "".join(
        f'<th scope="col"><div>{_bars(i, 17)}{proof.capitalize()}</div></th>'
        for i, proof in enumerate(PROOFS, 1)
    )
    used = {f.severity for _, f in findings}
    levels = [s for s in reversed(Severity) if s is not Severity.INFO or s in used]
    rows = "".join(
        f'<tr><th scope="row">{level}</th>{"".join(cell(level, proof) for proof in PROOFS)}</tr>'
        for level in levels
    )
    return (
        f'<section><h2>How bad, and how sure</h2><table class="mx"><thead><tr><th scope="col">Severity</th>'
        f"{head}</tr></thead><tbody>{rows}</tbody></table></section>"
    )


def _check(engine: EngineResult) -> str:
    why = f'<p class="why">{e("; ".join(engine.reasons[:3]))}</p>' if engine.reasons else ""
    return (
        f'<li class="st-{e(engine.status).replace(" ", "-")}">{_icon(ICONS[engine.status])}<div>'
        f'<div class="st"><b>{e(engine.engine)}</b><span class="word">{e(engine.status.capitalize())}</span>'
        f"</div>{why}</div></li>"
    )


def _lines(label: str, lines: list[str]) -> list[str]:
    more = [f"{label}: and {len(lines) - MAX_LINES} more"] if len(lines) > MAX_LINES else []
    return [f"{label}: {line}" for line in lines[:MAX_LINES]] + more


def render(report: Report) -> str:
    findings = list(enumerate(report.worst_first))
    loud = [(n, f) for n, f in findings if f.severity.rank >= Severity.MEDIUM.rank]
    quiet = findings[len(loud) :]
    checks = "".join(_check(x) for x in sorted(report.engines, key=lambda x: LOOK_HERE_FIRST.index(x.status)))
    extra = "".join(
        f"<li>{e(x)}</li>" for x in _lines("Not read", report.unread) + _lines("Note", report.notes)
    )
    extra = f'<ul class="extra">{extra}</ul>' if extra else ""
    checked = f'<section><h2>What was checked</h2><ul class="ck">{checks}</ul>{extra}</section>'
    summary = f'<div class="grid">{_matrix(findings)}{checked}</div>' if findings else checked
    problems = "".join(_problem(n, f) for n, f in loud)
    if problems:
        problems = f"<section><h2>Problems, worst first</h2>{problems}</section>"
    notes = "".join(_note(n, f) for n, f in quiet)
    if notes:
        why = "These are common in ordinary skills and projects. They are listed so that nothing is hidden."
        notes = f'<p class="lead">{why}</p><div class="small">{notes}</div>'
        notes = f"<section><h2>Small notes</h2>{notes}</section>"
    said = verdict(report).plain.replace("above.", "below.")  # here the notes come after the answer
    files = f"<span>{report.files} {'file' if report.files == 1 else 'files'}</span>"
    if report.mode == "spar":  # sparring tests a running app, not files
        files = ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Suspectra report: {e(report.target)}</title>
<style>{_style()}</style>
</head>
<body>
<header class="cover {_band(report)}"><div class="wrap">
<div class="top"><div class="brand">{_bars(3, 26)}Suspectra</div>
<span>{e(date.today().isoformat())}</span></div>
<h1>{_headline(report)}</h1>
<p class="said">{e(said)}</p>
<div class="meta"><b>{e(report.target)}</b>
{files}
<span>Suspectra {e(report.version)}</span></div>
</div></header>
<main class="wrap">
{summary}
{problems}
{notes}
<footer>This page has no scripts and loads nothing from the internet.</footer>
</main>
</body>
</html>
"""
