"""The HTML report must escape every piece of scanned text, so hidden markup or scripts cannot run."""

from suspectra.findings import EngineResult, Finding, Kind, Proof, Report, Severity, Source, Status
from suspectra.report import render

ATTACK = "<script>steal()</script>"


def a_report(findings):
    return Report(
        version="0.1.0",
        mode="skill",
        target=ATTACK + "/app",  # even the target name is hostile
        fingerprint="abc123",
        files=3,
        unread=[f"{ATTACK}.txt (too big)"],
        engines=[EngineResult(engine="Sparring", version="0.1.0", status=Status.CHECKED)],
        findings=findings,
    )


def a_finding():
    return Finding(
        kind=Kind.SCRIPTING,
        title=f"Title {ATTACK}",
        message=f"Message </div> {ATTACK}",
        advice=f"Advice {ATTACK}",
        severity=Severity.CRITICAL,
        proof=Proof.PROVEN,
        path=f"{ATTACK}/file.js",
        subject="x",
        steps=[f"step {ATTACK}", "user B: GET /notes/1 </table>"],
        sources=[Source(engine="Sparring", rule="r", severity=Severity.CRITICAL)],
    )


def test_hostile_text_is_escaped_everywhere():
    html = render(a_report([a_finding()]))
    # The only '<script' allowed is none at all: scanned content must never appear as a live tag.
    assert "<script" not in html.lower()
    assert "</div> <script>".lower() not in html.lower()
    assert "&lt;script&gt;" in html  # it is shown as text instead
    assert html.startswith("<!DOCTYPE html>")
    assert "no scripts" in html


def test_a_clean_report_renders_a_verdict_and_the_engines():
    html = render(a_report([]))
    assert "Sparring" in html
    assert "checked" in html
    assert "No findings to replay" in html


def test_the_worst_finding_comes_first():
    ranks = [Severity.LOW, Severity.CRITICAL, Severity.MEDIUM, Severity.HIGH]
    findings = [a_finding().model_copy(update={"severity": s, "title": f"is {s.value}"}) for s in ranks]
    report = a_report(findings)
    places = [render(report).index(f"is {s}") for s in ("critical", "high", "medium", "low")]
    assert places == sorted(places)
    assert [f.severity.value for f in report.worst_first] == ["critical", "high", "medium", "low"]
