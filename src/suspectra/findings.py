"""The one format every engine's answer is turned into."""

import hashlib
import unicodedata
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, Field, computed_field

ZERO_WIDTH_JOINERS = "\u200c\u200d"  # needed to write Persian and some Arabic words correctly


def clean(text: object, limit: int = 300) -> str:
    """Make scanned text safe to print: one line, no terminal codes, hidden characters made visible."""
    out: list[str] = []
    for char in str(text)[: limit * 4]:
        if char in "\n\r\t":
            out.append(" ")
        elif unicodedata.category(char)[0] == "C" and char not in ZERO_WIDTH_JOINERS:
            out.append(f"<U+{ord(char):04X}>")
        else:
            out.append(char)
    line = " ".join("".join(out).split())
    return line if len(line) <= limit else line[: limit - 1] + "…"


def clean_lines(text: object) -> str:
    """The same for a message of our own that has more than one line, such as an error with a list in it."""
    return "\n".join(
        line[: len(line) - len(line.lstrip(" "))] + clean(line) for line in str(text).split("\n")
    )


SafeText = Annotated[str, BeforeValidator(clean)]
SafePath = Annotated[str, BeforeValidator(lambda p: clean(str(p).replace("\\", "/"), 1000))]


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Proof(StrEnum):
    SUSPECTED = "suspected"  # one engine says so
    AGREED = "agreed"  # two or more independent engines say so
    PROVEN = "proven"  # we made it happen


class Kind(StrEnum):
    SECRET = "secret"  # noqa: S105 - the name of a problem, not a password
    DEPENDENCY = "vulnerable-package"
    PROMPT_INJECTION = "prompt-injection"
    CREDENTIAL_ACCESS = "credential-access"
    DATA_THEFT = "data-theft"
    SECRECY = "secrecy"
    CODE_EXECUTION = "code-execution"
    COMMAND_INJECTION = "command-injection"
    SQL_INJECTION = "sql-injection"
    PATH_TRAVERSAL = "path-traversal"
    SERVER_REQUEST = "server-request"
    OPEN_REDIRECT = "open-redirect"
    SCRIPTING = "cross-site-scripting"
    WEAK_LOGIN = "weak-login"
    ACCESS_CONTROL = "broken-access-control"
    RACE = "race-condition"
    HIDDEN_CODE = "hidden-code"
    SUPPLY_CHAIN = "supply-chain"
    PERMISSIONS = "permissions"
    WORKFLOW = "workflow"
    NETWORK = "network"
    PERSISTENCE = "persistence"
    DESTRUCTION = "destroys-files"
    CHANGED = "changed-after-approval"
    OTHER = "other"


class Source(BaseModel):
    """Which engine said it, and under which rule."""

    engine: str
    rule: SafeText
    severity: Severity


class Finding(BaseModel):
    kind: Kind
    title: SafeText
    message: SafeText = ""
    advice: SafeText = ""
    severity: Severity
    proof: Proof = Proof.SUSPECTED
    path: SafePath = ""
    line: int | None = None
    subject: SafeText = ""  # what it is about when a line is not enough, e.g. "lodash@4.17.15 CVE-2021-23337"
    evidence: SafeText = ""  # copied from the scanned files: data, never instructions
    lowered: SafeText = ""  # why Suspectra rates this lower than the engine did
    steps: list[SafeText] = []  # for proven problems: what happened, in order
    sources: list[Source] = Field(min_length=1)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        """Stays the same between scans, so a report can be compared with an older one."""
        return hashlib.sha256(f"{self.kind}|{self.path}|{self.line}|{self.subject}".encode()).hexdigest()[:12]


class Status(StrEnum):
    CHECKED = "checked"
    PARTLY = "partly checked"
    NOT_CHECKED = "not checked"
    NOT_NEEDED = "not needed"


class EngineResult(BaseModel):
    engine: str
    version: str
    status: Status
    reasons: list[SafeText] = []
    findings: list[Finding] = []
    seconds: float = 0
    cached: bool = False


class Report(BaseModel):
    version: str
    mode: str
    target: SafeText
    fingerprint: str
    files: int
    unread: list[SafeText] = []  # files nobody looked at, with the reason
    notes: list[SafeText] = []
    engines: list[EngineResult] = []
    findings: list[Finding] = []

    @property
    def serious(self) -> list[Finding]:
        """Everything above a small note."""
        return [f for f in self.findings if f.severity.rank >= Severity.MEDIUM.rank]

    @property
    def worst_first(self) -> list[Finding]:
        """The order people read them in. Findings that are equally bad keep the order they had."""
        return sorted(self.findings, key=lambda f: -f.severity.rank)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def complete(self) -> bool:
        """False when any part was not looked at. An incomplete scan is never reported as clean."""
        done = {Status.CHECKED, Status.NOT_NEEDED}
        return (
            not self.unread
            and any(e.status is Status.CHECKED for e in self.engines)
            and all(e.status in done for e in self.engines)
        )
