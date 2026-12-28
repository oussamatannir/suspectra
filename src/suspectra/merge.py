"""Turn the engines' separate answers into one list without repeats."""

from collections.abc import Iterable

from suspectra.findings import Finding, Kind, Proof

NEARBY = 1  # engines often disagree by one line about where the same problem starts


def _rules(finding: Finding) -> set[tuple[str, str]]:
    return {(s.engine, s.rule) for s in finding.sources}


def _same(a: Finding, b: Finding) -> bool:
    if a.kind is not b.kind or a.path != b.path or a.kind is Kind.OTHER:
        return False
    if a.subject or b.subject:
        return a.subject == b.subject and a.line == b.line
    if a.line is None or b.line is None:
        return False
    if {s.engine for s in a.sources} & {s.engine for s in b.sources}:
        # One engine giving two different reasons means two problems, even on one line.
        return a.line == b.line and bool(_rules(a) & _rules(b))
    return abs(a.line - b.line) <= NEARBY


def _proof(finding: Finding) -> Proof:
    if finding.proof is Proof.PROVEN:
        return Proof.PROVEN
    # Every engine looks package problems up in the same public database, so two engines saying it
    # is still only one opinion.
    if finding.kind is Kind.DEPENDENCY:
        return Proof.SUSPECTED
    return Proof.AGREED if len({s.engine for s in finding.sources}) > 1 else Proof.SUSPECTED


def _join(a: Finding, b: Finding) -> Finding:
    first, second = (a, b) if a.severity.rank >= b.severity.rank else (b, a)
    seen = {(s.engine, s.rule): s for s in [*first.sources, *second.sources]}
    proof = Proof.PROVEN if Proof.PROVEN in (a.proof, b.proof) else Proof.SUSPECTED
    return first.model_copy(
        update={
            "sources": list(seen.values()),
            "proof": proof,
            "line": min((x for x in (a.line, b.line) if x is not None), default=None),
            "message": first.message or second.message,
            "advice": first.advice or second.advice,
            "evidence": first.evidence or second.evidence,
            "steps": first.steps or second.steps,
        }
    )


def merge(findings: Iterable[Finding]) -> list[Finding]:
    merged: list[Finding] = []
    for finding in sorted(
        findings, key=lambda f: (f.path, f.line or 0, f.kind, f.sources[0].engine, f.title)
    ):
        for index, known in enumerate(merged):
            if _same(known, finding):
                merged[index] = _join(known, finding)
                break
        else:
            merged.append(finding)
    done = [f.model_copy(update={"proof": _proof(f)}) for f in merged]
    order = list(Proof)
    return sorted(done, key=lambda f: (-f.severity.rank, -order.index(f.proof), f.path, f.line or 0, f.title))
