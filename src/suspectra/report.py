"""Turn a report into one self-contained HTML file that plays back what happened, step by step.

Everything that came from the scanned files — titles, messages, replay steps, file names — is hostile and
is escaped before it goes into the page. The page has no JavaScript and loads nothing from the internet,
so text hidden in a scanned file cannot run here and cannot call home. The look is deliberately plain.
"""

from __future__ import annotations

import html
from datetime import date

from suspectra.findings import Report, Severity
from suspectra.show import verdict

SEVERITY_ORDER = {s: i for i, s in enumerate(reversed(list(Severity)))}
STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 2rem 1rem; background: #f6f7f9; color: #1c2024;
  font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 820px; margin: 0 auto; }
h1 { font-size: 1.5rem; margin: 0 0 .25rem; }
.sub { color: #6b7280; margin: 0 0 1.5rem; }
.verdict { font-weight: 600; font-size: 1.1rem; padding: .9rem 1.1rem; border-radius: .6rem;
  background: #fff; border: 1px solid #e5e7eb; margin-bottom: 1.5rem; }
.verdict.clean { border-left: 4px solid #16a34a; }
.verdict.problems { border-left: 4px solid #dc2626; }
.verdict.partial { border-left: 4px solid #d97706; }
table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb;
  border-radius: .6rem; overflow: hidden; margin-bottom: 1.5rem; }
td { padding: .5rem .8rem; border-top: 1px solid #f0f1f3; vertical-align: top; }
tr:first-child td { border-top: none; }
.state { font-weight: 600; white-space: nowrap; }
.state.checked { color: #16a34a; } .state.partly { color: #d97706; }
.state.not.checked { color: #dc2626; } .state.not.needed { color: #9ca3af; }
.finding { background: #fff; border: 1px solid #e5e7eb; border-radius: .6rem; padding: 1rem 1.1rem;
  margin-bottom: 1rem; border-left: 4px solid #9ca3af; }
.finding.critical { border-left-color: #b91c1c; } .finding.high { border-left-color: #dc2626; }
.finding.medium { border-left-color: #d97706; } .finding.low { border-left-color: #0891b2; }
.badge { display: inline-block; font-size: .72rem; font-weight: 700; letter-spacing: .03em;
  padding: .15rem .5rem; border-radius: .35rem; color: #fff; background: #6b7280; vertical-align: middle; }
.badge.critical { background: #b91c1c; } .badge.high { background: #dc2626; }
.badge.medium { background: #d97706; } .badge.low { background: #0891b2; }
.finding h2 { font-size: 1.05rem; margin: .1rem 0 .4rem; display: inline; }
.where { color: #2563eb; font-family: ui-monospace, monospace; font-size: .85rem; }
.message { margin: .4rem 0; }
.replay { margin: .6rem 0; padding: .6rem .8rem; background: #f8fafc; border-radius: .4rem;
  font-family: ui-monospace, monospace; font-size: .82rem; white-space: pre-wrap; word-break: break-word; }
.replay .n { color: #9ca3af; }
.advice { margin: .4rem 0 .1rem; }
.proof { color: #6b7280; font-size: .85rem; }
.list { color: #6b7280; font-size: .9rem; margin: .2rem 0; }
footer { color: #9ca3af; font-size: .85rem; margin-top: 2rem; text-align: center; }
"""


def e(text: object) -> str:
    return html.escape(str(text))


def _band(report: Report) -> str:
    if report.findings:
        return "problems"
    return "partial" if not report.complete else "clean"


def _finding_html(report: Report) -> list[str]:
    out: list[str] = []
    for finding in sorted(report.findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.path)):
        sev = finding.severity.value
        engines = ", ".join(sorted({s.engine for s in finding.sources}))
        where = finding.path + (f":{finding.line}" if finding.line else "")
        parts = [f'<div class="finding {e(sev)}">']
        parts.append(f'<span class="badge {e(sev)}">{e(sev.upper())}</span> <h2>{e(finding.title)}</h2>')
        if where:
            parts.append(f'<div class="where">{e(where)}</div>')
        if finding.message:
            parts.append(f'<p class="message">{e(finding.message)}</p>')
        if finding.evidence:
            parts.append(f'<p class="message">Found in the file: “{e(finding.evidence)}”</p>')
        if finding.lowered:
            parts.append(f'<p class="message">Rated lower: {e(finding.lowered)}.</p>')
        if finding.steps:
            rows = "\n".join(
                f'<span class="n">{i:>2}.</span> {e(step)}' for i, step in enumerate(finding.steps, 1)
            )
            parts.append(f'<div class="replay">{rows}</div>')
        if finding.advice:
            parts.append(f'<p class="advice"><strong>What to do:</strong> {e(finding.advice)}</p>')
        parts.append(f'<p class="proof">{e(finding.proof.capitalize())} by {e(engines)}</p>')
        parts.append("</div>")
        out.append("".join(parts))
    return out


def render(report: Report) -> str:
    rows = "\n".join(
        f"<tr><td>{e(eng.engine)}</td>"
        f'<td class="state {e(eng.status)}">{e(eng.status)}</td>'
        f"<td>{e('; '.join(eng.reasons[:3]) or f'{eng.seconds:.1f} s')}</td></tr>"
        for eng in report.engines
    )
    unread = "\n".join(f'<p class="list">Not read: {e(line)}</p>' for line in report.unread[:20])
    notes = "\n".join(f'<p class="list">Note: {e(line)}</p>' for line in report.notes[:20])
    findings = "\n".join(_finding_html(report)) or '<p class="list">No findings to replay.</p>'
    band, said = _band(report), e(verdict(report).plain)
    sub = f"{e(report.target)} · {e(report.mode)} · {e(date.today().isoformat())} · {report.files} files"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Suspectra report — {e(report.target)}</title>
<style>{STYLE}</style>
</head>
<body>
<main>
<h1>Suspectra report</h1>
<p class="sub">{sub}</p>
<div class="verdict {band}">{said}</div>
<table>{rows}</table>
{unread}
{notes}
{findings}
<footer>Suspectra {e(report.version)}. This page has no scripts and loads nothing from the internet.</footer>
</main>
</body>
</html>
"""
