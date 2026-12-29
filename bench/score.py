"""Pure scoring for the scoreboard: turn reports and labels into measured results, with no scanning."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

ALARM = {"medium", "high", "critical"}  # a lower rating is not a catch, and not a false alarm either


@dataclass
class Row:
    name: str
    malicious: bool
    final: bool
    caught: bool = False  # a malicious sample flagged with the right class, at an alarming level
    flagged: bool = False  # any finding at all
    false_alarm: bool = False  # a benign sample flagged at an alarming level
    engines: list[str] = field(default_factory=list)  # who flagged it, even with a small note
    catchers: list[str] = field(default_factory=list)  # whose findings make it count as caught
    kinds: list[str] = field(default_factory=list)
    proven: bool = False
    complete: bool = True  # False when an engine could not do its part


def score_one(report: dict, sample: dict) -> Row:
    findings = report.get("findings", [])
    classes = set(sample.get("classes", []))
    kinds = [f["kind"] for f in findings]
    engines = sorted({s["engine"] for f in findings for s in f.get("sources", [])})
    row = Row(
        name=sample["name"],
        malicious=sample["malicious"],
        final=sample.get("final", False),
        flagged=bool(findings),
        engines=engines,
        kinds=kinds,
        proven=any(f.get("proof") == "proven" for f in findings),
        complete=report.get("complete", False),
    )
    if sample["malicious"]:
        loud = [f for f in findings if f["severity"] in ALARM and (not classes or f["kind"] in classes)]
        row.caught = bool(loud)
        row.catchers = sorted({s["engine"] for f in loud for s in f.get("sources", [])})
    else:
        row.false_alarm = any(f["severity"] in ALARM for f in findings)
    return row


def summarise(rows: list[Row]) -> dict:
    bad = [r for r in rows if r.malicious]
    good = [r for r in rows if not r.malicious]
    per_engine: dict[str, int] = defaultdict(int)
    for row in bad:
        for engine in row.catchers:
            per_engine[engine] += 1
    return {
        "malicious": len(bad),
        "caught": sum(r.caught for r in bad),
        "missed": [r.name for r in bad if not r.caught],
        "benign": len(good),
        "false_alarms": [r.name for r in good if r.false_alarm],
        "proven": sum(r.proven for r in bad),
        "incomplete": [r.name for r in rows if not r.complete],
        "per_engine": dict(sorted(per_engine.items(), key=lambda kv: -kv[1])),
        "final": {
            "malicious": sum(r.malicious for r in rows if r.final),
            "benign": sum(not r.malicious for r in rows if r.final),
            "caught": sum(r.caught for r in rows if r.final and r.malicious),
            "false_alarms": sum(r.false_alarm for r in rows if r.final and not r.malicious),
        },
    }


def _held_out(final: dict) -> str:
    if not final["malicious"] + final["benign"]:
        return "- **Held-out samples:** none at the moment, so no number here is a test on unknown samples."
    return (
        f"- **Held-out samples:** {final['caught']}/{final['malicious']} caught, "
        f"{final['false_alarms']}/{final['benign']} false alarms. Written before the rules were last "
        "changed, and measured once."
    )


def markdown(rows: list[Row], summary: dict, measured_on: str) -> str:
    recall = f"{summary['caught']}/{summary['malicious']}"
    fa = summary["false_alarms"]
    lines = [
        "# Suspectra scoreboard",
        "",
        "Measured on Suspectra's own labelled set of skill samples (see `bench/corpus.py`). Every sample is",
        "lab-safe and runs only in the sealed box. Numbers are published as measured, including misses and",
        "false alarms. Reproduce with `python bench/run.py`.",
        "",
        f"- **Caught:** {recall} malicious samples ({summary['proven']} proven by the sealed run)",
        f"- **False alarms:** {len(fa)}/{summary['benign']} benign samples flagged"
        + (f" ({', '.join(fa)})" if fa else ""),
        _held_out(summary["final"]),
        f"- **Not fully checked:** {', '.join(summary['incomplete']) or 'none'}",
        f"- Measured {measured_on}.",
        "",
        "Read these numbers with care. The set is small, and the same person wrote the samples and the",
        "tool, so it shows what Suspectra can and cannot see, not how often it is right on skills found in",
        "the wild. All of them have been used while building, or were already in the project when the rules",
        "were last changed.",
        "",
        "Earlier held-out sets, each measured once on 2026-12-28 and used to improve Suspectra afterwards:",
        "",
        "1. 2 of 4 caught, 3 of 4 false alarms.",
        "2. 3 of 6 caught, no false alarms. The three misses were attacks written only as text.",
        "3. 7 of 8 caught, 2 of 8 false alarms. Only texts, the hardest kind, because there is no script to",
        "   run in the box. They were written before the wording rules were changed, but by the same author,",
        "   who therefore knew them while changing the rules. With the older rules, the wording check alone",
        "   found none of the 8.",
        "",
        "How often real skills are flagged is in [README.md](README.md).",
        "",
        "## Per sample",
        "",
        "| Sample | Truth | Result | Engines that flagged it |",
        "| --- | --- | --- | --- |",
    ]
    for row in sorted(rows, key=lambda r: (not r.malicious, r.name)):
        truth = "malicious" if row.malicious else "benign"
        if row.malicious:
            result = "caught" if row.caught else ("flagged, other class" if row.flagged else "MISSED")
        else:
            result = "FALSE ALARM" if row.false_alarm else "clean"
        label = row.name + (" ·final" if row.final else "")
        lines.append(f"| {label} | {truth} | {result} | {', '.join(row.engines) or '—'} |")
    if summary["per_engine"]:
        lines += [
            "",
            "## Catches by engine",
            "",
            "| Engine | Malicious samples its findings caught |",
            "| --- | --- |",
        ]
        lines += [f"| {name} | {count} |" for name, count in summary["per_engine"].items()]
    lines += [
        "",
        "Misses are listed above and kept in the set on purpose: a scoreboard that hides them is not honest.",
        "",
    ]
    return "\n".join(lines) + "\n"
