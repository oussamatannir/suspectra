import hashlib
import re
from pathlib import Path, PurePosixPath
from typing import Any

from suspectra import pins
from suspectra.engines.base import CODE, Answer, Engine, Job, last_line, read_json, severity
from suspectra.findings import Finding, Kind, Severity, Source
from suspectra.process import EngineFailure, run
from suspectra.snapshot import Snapshot

OUR_RULES = Path(__file__).parent.parent / "data" / "rules"
LEVELS = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "info": Severity.LOW}
OUR_CODE = CODE | {".py"}
# Languages the malicious-code rules can read on top of ours.
MORE_CODE = OUR_CODE | {".sh", ".bash", ".php", ".rb", ".lua", ".java", ".go", ".cs"}
# Code that nobody reads here. A project in one of these must not come out as "no problems found".
UNREAD = {
    *(".java", ".jsp", ".kt", ".kts", ".scala", ".groovy", ".php", ".rb", ".erb", ".go", ".rs", ".swift"),
    *(".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".cs", ".cshtml", ".vb", ".fs", ".dart", ".lua", ".pl"),
    *(".pm", ".ex", ".exs", ".erl", ".clj", ".hs", ".r", ".jl", ".vue", ".svelte", ".ejs", ".sol"),
    *(".phtml", ".php5", ".php7", ".asp", ".aspx", ".ipynb", ".hta"),
}
SCRIPTS = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".vbs", ".applescript"}
PAGES = {".html", ".htm", ".xhtml"}
# A script written inside a page. Blocks of data, such as application/ld+json, are not scripts.
IN_A_PAGE = re.compile(
    rb"<script(?![^<>]{0,2000}(?:\bsrc\s*=|\btype\s*=\s*[\"']?(?:application/(?:ld\+)?json|text/template)))"
    rb"[^<>]{0,2000}>\s*[^\s<]|\son[a-z]{3,20}\s*=\s*[\"']|javascript:",
    re.I,
)
BATCH = 100


def parse(answer: Any, job: Job) -> tuple[Answer, set[str]]:
    result = Answer()
    for hit in answer["results"]:
        extra = hit["extra"]
        about = extra.get("metadata") or {}
        rule = str(hit["check_id"]).rsplit(".", 1)[-1]  # Opengrep puts the folder in front of the name
        level = severity(extra.get("severity"), LEVELS)
        kind = Kind(about["kind"]) if "kind" in about else Kind.CODE_EXECUTION
        if "obfuscation" in rule:
            kind = Kind.HIDDEN_CODE
        result.findings.append(
            Finding(
                kind=kind,
                title=about.get("title") or rule.replace("-", " ").replace("_", " ").capitalize(),
                message=extra.get("message") or "",
                severity=level,
                path=job.relative(hit["path"]),
                line=hit["start"]["line"],
                sources=[Source(engine=pins.OPENGREP.name, rule=rule, severity=level)],
            )
        )
    for error in answer.get("errors") or []:
        where = job.relative(str(error["path"])) if error.get("path") else ""
        # An absolute path here is one of our own rule files, not a file of the project.
        inside = bool(where) and not Path(where).is_absolute()
        result.gaps.append(
            f"{where} could only be partly read" if inside else "one of the rules did not work"
        )
    return result, {job.relative(p) for p in answer["paths"]["scanned"]}


def _nameless(snapshot: Snapshot) -> tuple[int, int, int]:
    """Code that the name of the file does not show: scripts inside pages, programs, shell scripts. For a
    skill other engines read every file, and the sealed box runs such programs."""
    if snapshot.mode == "skill":
        return 0, 0, 0
    pages = sum(
        bool(IN_A_PAGE.search(snapshot.place(path).read_bytes())) for path in snapshot.with_suffix(PAGES)
    )
    programs = shell = 0
    for path in snapshot.files:
        if not PurePosixPath(path).suffix:
            with snapshot.place(path).open("rb") as file:
                first = file.readline(200)
            if first.startswith(b"#!"):
                in_shell = bool(re.search(rb"\b(?:ba|z|da|k)?sh\b", first))
                shell, programs = shell + in_shell, programs + (not in_shell)
    return pages, programs, shell


class Opengrep(Engine):
    pin = pins.OPENGREP
    revision = 3

    def not_needed(self, snapshot: Snapshot) -> str:
        if snapshot.with_suffix(self._suffixes(snapshot) | UNREAD | SCRIPTS) or any(_nameless(snapshot)):
            return ""
        return "no code in a language our rules cover"

    @staticmethod
    def _suffixes(snapshot: Snapshot) -> set[str]:
        return MORE_CODE if snapshot.mode == "skill" else OUR_CODE

    def _unread(self, snapshot: Snapshot, seen: Answer) -> None:
        """Say which code our rules cannot read. A few scripts beside an app are only worth a note."""
        covered = self._suffixes(snapshot)
        minor = SCRIPTS if snapshot.mode == "scan" and snapshot.with_suffix(covered) else set()
        for kind in sorted((UNREAD | SCRIPTS) - covered):
            if number := len(snapshot.with_suffix({kind})):
                files = "file was" if number == 1 else "files were"
                line = (
                    f"{number} {kind} {files} not read for risky code (our rules do not know that language)"
                )
                (seen.notes if kind in minor else seen.gaps).append(line)
        pages, programs, shell = _nameless(snapshot)
        if pages:
            seen.gaps.append(
                f"{pages} web pages have scripts inside them, which were not read for risky code"
            )
        if programs:
            seen.gaps.append(f"{programs} programs without a file ending were not read for risky code")
        if shell:
            line = f"{shell} shell scripts without a file ending were not read for risky code"
            (seen.notes if minor else seen.gaps).append(line)

    def _rules(self, job: Job) -> list[Path]:
        # The malicious-code rules flag things that are normal in your own project, so only skills get them.
        return [OUR_RULES, job.require(pins.APIIRO)] if job.snapshot.mode == "skill" else [OUR_RULES]

    def recipe(self, job: Job) -> str:
        ours = b"".join(p.read_bytes() for p in sorted(OUR_RULES.glob("*.yml")))
        return hashlib.sha256(ours).hexdigest() + (
            pins.APIIRO.version if job.snapshot.mode == "skill" else ""
        )

    def check(self, job: Job) -> Answer:
        program, rules = job.program(self.pin), self._rules(job)
        root = job.snapshot.root
        if not job.snapshot.with_suffix(self._suffixes(job.snapshot)):
            nothing = Answer()
            self._unread(job.snapshot, nothing)
            return nothing
        command = [program, "scan", "--json", "--quiet", "--disable-nosem", "--no-git-ignore", "--jobs=2"]
        command += ["--max-target-bytes=0", *(f"--config={r}" for r in rules)]
        # Opengrep skips folders such as "tests" unless the project has its own, here empty, ignore file.
        own = root / ".semgrepignore"
        own.write_text("", "utf-8")
        try:
            result, seen = self._ask([*command, f"--project-root={root}", str(root)], job)
        finally:
            own.unlink()
        # Some names, such as *.min.js, are skipped even then. Naming the files one by one gets them read.
        missed = sorted(job.snapshot.with_suffix(self._suffixes(job.snapshot)) - seen)
        for start in range(0, len(missed), BATCH):
            targets = [str(root / p) for p in missed[start : start + BATCH]]
            more, also_seen = self._ask([*command, "--", *targets], job)
            result.findings += more.findings
            result.gaps += more.gaps
            seen |= also_seen
        if left := sorted(set(missed) - seen):
            result.gaps.append(f"{len(left)} code files were skipped, for example {left[0]}")
        self._unread(job.snapshot, result)
        return result

    @staticmethod
    def _ask(command: list[str], job: Job) -> tuple[Answer, set[str]]:
        done = run(command, job.work, 300)
        if not done.out.strip():
            raise EngineFailure(f"stopped with an error: {last_line(done.err)}")
        return parse(read_json(done.out), job)
