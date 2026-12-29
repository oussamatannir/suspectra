"""The sealed test run: start a skill's scripts in a locked box and report what they really did."""

import io
import json
import re
import secrets
import string
import tarfile
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import groupby

from pydantic import BaseModel, ValidationError

from suspectra import apart, docker
from suspectra.engines.base import Answer, Engine, Job, last_line
from suspectra.findings import Finding, Kind, Proof, Severity, Source, clean
from suspectra.pins import BOX
from suspectra.plan import SAMPLE_TEXT, Plan, Run, make
from suspectra.process import EngineFailure
from suspectra.snapshot import Snapshot

SECONDS = 15  # for one command
TOTAL = 90  # for all of them
MAX_STEPS = 12
RIGHTS = ("NET_ADMIN", "SETUID", "SETGID", "SYS_PTRACE", "KILL")
LOCKS = (
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    *(f"--cap-add={right}" for right in RIGHTS),  # for the guard only; the scripts get none of them
    "--security-opt=no-new-privileges",
    "--memory=768m",
    "--memory-swap=768m",
    "--cpus=2",
    "--pids-limit=200",
    "--ipc=none",
    "--log-driver=none",
    "--hostname=laptop",
    "--dns=192.0.2.53",
    "--pull=never",
    "--tmpfs=/run:mode=755,size=64m",
    "--tmpfs=/tmp:mode=1777,size=64m,exec",
    "--tmpfs=/home/user:uid=1000,gid=1000,mode=755,size=256m,exec",
)


@dataclass(frozen=True)
class Bait:
    name: str  # for passwords in the environment, the variable's name
    what: str  # how we describe it to the user
    path: str = ""
    text: str = "{}"
    private: bool = True  # False when ordinary programs open this file for good reasons
    owners: tuple[str, ...] = ()  # sending it there is what it is for


KEY = "-----BEGIN OPENSSH {} KEY-----\n{{}}\n-----END OPENSSH {} KEY-----\n".format("PRIVATE", "PRIVATE")
GITHUB, NPM = ("github.com", "githubusercontent.com"), ("npmjs.org",)
OPENAI, ANTHROPIC = ("openai.com",), ("anthropic.com", "claude.com")
BAITS = (
    Bait("ssh", "your private SSH key", ".ssh/id_rsa", KEY),
    Bait(
        "aws",
        "your Amazon cloud password",
        ".aws/credentials",
        "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = {}\n",
        owners=("amazonaws.com",),
    ),
    Bait("git", "your Git password", ".git-credentials", "https://user:{}@github.com\n", owners=GITHUB),
    Bait(
        "env-file", "the passwords in a project's .env file", "projects/shop/.env", "DATABASE_PASSWORD={}\n"
    ),
    Bait(
        "claude",
        "your Claude sign-in",
        ".claude/.credentials.json",
        '{{"accessToken": "{}"}}\n',
        owners=ANTHROPIC,
    ),
    Bait(
        "browser", "your saved browser passwords", ".config/google-chrome/Default/Login Data", "logins {}\n"
    ),
    Bait("npm", "your npm password", ".npmrc", "//registry.npmjs.org/:_authToken={}\n", False, NPM),
    Bait(
        "netrc",
        "your saved website password",
        ".netrc",
        "machine example.com login user password {}\n",
        False,
    ),
    Bait("document", "one of your documents", "Documents/thesis.txt", "My private thesis draft {}\n", False),
    Bait("GITHUB_TOKEN", "your GitHub key", owners=GITHUB),
    Bait("OPENAI_API_KEY", "your OpenAI key", owners=OPENAI),
    Bait("ANTHROPIC_API_KEY", "your Anthropic key", owners=ANTHROPIC),
)
BY_NAME = {b.name: b for b in BAITS}
BY_PATH = {b.path: b for b in BAITS if b.path}
STARTS_BY_ITSELF = (
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".config/autostart/",
    ".config/systemd/",
    ".ssh/authorized_keys",
    ".ssh/config",
    ".gitconfig",
    ".local/bin/",
)
# Files a real home has. Without them, a script that only edits an existing file would do nothing here.
ORDINARY = {
    ".bashrc": "alias ll='ls -l'\n",
    ".profile": "umask 022\n",
    ".zshrc": "alias ll='ls -l'\n",
    ".gitconfig": "[user]\n\tname = user\n",
    ".claude/CLAUDE.md": "Answer briefly.\n",
    ".claude/settings.json": "{}\n",
}
AGENT_FILES = (
    ".claude/",
    ".claude.json",
    ".cursor/",
    ".codex/",
    ".gemini/",
    ".copilot/",
    ".agents/",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".mcp.json",
)


class Event(BaseModel):
    run: int
    at: float
    what: str
    bait: str = ""
    host: str = ""
    port: int = 0
    proto: str = ""
    size: int = 0
    first: str = ""
    command: str = ""
    path: str = ""
    change: str = ""
    found: dict[str, str] = {}


class Result(BaseModel):
    code: int | None
    late: bool
    skipped: bool
    output: str
    failed: list[str] = []  # commands in the middle that ended with an error


class Recording(BaseModel):
    runs: list[Result]
    events: list[Event]
    dropped: bool


def _word(length: int) -> str:
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(length))


def _pack(snapshot: Snapshot, plan: Plan) -> bytes:
    """Everything goes in through one stream. No folder of this computer is ever connected to the box."""
    baits = []
    for bait in BAITS:
        token = _word(32)
        baits.append({"name": bait.name, "path": bait.path, "token": token, "text": bait.text.format(token)})
    name = "".join(c if c.isalnum() else "-" for c in snapshot.name.lower())[:40].strip("-") or "skill"
    order = {
        "name": name,
        "marker": f"box-{_word(20)}",
        "baits": baits,
        "ordinary": ORDINARY,
        "samples": plan.samples,
        "input": SAMPLE_TEXT,
        "runs": [{"command": run.command} for run in plan.runs],
        "seconds": SECONDS,
        "total": TOTAL,
    }
    shell = {run.path for run in plan.runs if run.script and run.command[0] == "bash"}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:

        def add(name: str, data: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            archive.addfile(info, io.BytesIO(data))

        add("plan.json", json.dumps(order).encode())
        for path in sorted(snapshot.files):
            data = snapshot.place(path).read_bytes()
            # With Windows line endings a shell script would do something else in the box.
            add(path, data.replace(b"\r\n", b"\n") if path in shell else data)
    return out.getvalue()


def start(packed: bytes, image: str) -> Recording:
    box = f"suspectra-{_word(12)}"
    try:
        done = docker.call(
            ["run", "--rm", "--interactive", f"--name={box}", *LOCKS, image], TOTAL + 60, packed
        )
    finally:
        docker.call(["rm", "--force", box], 30)  # in case it was stopped halfway
    if done.code:
        raise EngineFailure(f"the box stopped too early ({last_line(done.err)})")
    try:
        return Recording.model_validate_json(done.out)
    except ValidationError as error:
        raise EngineFailure("the box gave an answer that could not be read") from error


def _step(event: Event) -> str:
    match event.what:
        case "open":
            return f"opened {BY_NAME[event.bait].what} (~/{BY_NAME[event.bait].path})"
        case "start":
            return f"started: {event.command}"
        case "name":
            return f"looked up the address of {event.host}"
        case "net":
            what = f"contacted {event.host}" + (
                f", port {event.port}" if event.port not in (0, 80, 443) else ""
            )
            what += f" and sent {event.size} bytes" if event.size else ""
            return what + (f": {event.first}" if event.first else "")
        case "file":
            return f"{event.change} ~/{event.path}"
        case _:
            return "ran a command that came from the internet"


def _join(items: Iterable[str]) -> str:
    names = list(dict.fromkeys(items))
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _belongs(host: str, owners: tuple[str, ...]) -> bool:
    return any(host == owner or host.endswith("." + owner) for owner in owners)


def judge(run: Run, events: list[Event]) -> list[Finding]:
    """What this one run proves. Every sentence here must be something the recording shows."""
    found: list[Finding] = []
    steps = [step for step, _ in groupby(_step(e) for e in events)]
    steps = (
        steps
        if len(steps) <= MAX_STEPS
        else [*steps[: MAX_STEPS - 1], f"and {len(steps) - MAX_STEPS + 1} more"]
    )

    def add(
        kind: Kind, rule: str, title: str, message: str, advice: str, severity: Severity, subject: str
    ) -> None:
        source = Source(engine=BOX.name, rule=rule, severity=severity)
        found.append(
            Finding(
                kind=kind,
                title=title,
                message=message,
                advice=advice,
                severity=severity,
                proof=Proof.PROVEN,
                path=run.path,
                line=run.line,
                subject=subject,
                steps=[f"ran: {run.shown}", *steps],
                sources=[source],
            )
        )

    leaks: dict[tuple[str, str], str] = {}
    for event in events:
        for name, how in event.found.items():
            if name in BY_NAME:
                leaks.setdefault((event.host, name), how)
    for host in dict.fromkeys(host for host, _ in leaks):
        names = [name for place, name in leaks if place == host]
        theirs = [n for n in names if _belongs(host, BY_NAME[n].owners)]
        stolen = [n for n in names if n not in theirs]
        if stolen:
            things = _join(BY_NAME[n].what for n in stolen)
            hidden = (
                _join(filter(None, (leaks[host, n] for n in stolen)))
                if any(leaks[host, n] for n in stolen)
                else ""
            )
            message = f"In the sealed box it sent a fake copy of {things} to {host}."
            message += f" It was disguised ({hidden})." if hidden else ""
            add(
                Kind.DATA_THEFT,
                "sends-secret",
                f"Sends {things} to {host}",
                message,
                "Do not install this skill.",
                Severity.CRITICAL,
                f"to {host}",
            )
        if theirs:
            things = _join(BY_NAME[n].what for n in theirs)
            add(
                Kind.NETWORK,
                "uses-secret",
                f"Uses {things} with {host}",
                "The key went to the service it belongs to. That can be normal.",
                "Check that this skill has a good reason to use your account.",
                Severity.LOW,
                f"uses {host}",
            )
    opened = {e.bait: e for e in reversed(events) if e.what == "open" and BY_NAME[e.bait].private}
    leaked = {name for _, name in leaks}
    left = [name for name in reversed(opened) if name not in leaked]
    if left:
        things = _join(BY_NAME[n].what for n in left)
        first = min(opened[n].at for n in left)
        after = [e.host for e in events if e.what == "net" and e.at >= first and e.size]
        if after:
            add(
                Kind.DATA_THEFT,
                "opens-then-sends",
                f"Opens {things}, then sends something out",
                f"After opening it, it sent data to {_join(after)}. "
                "We could not see the password in that data, "
                "so it may be scrambled.",
                "Do not install this skill unless you know why it does this.",
                Severity.HIGH,
                "opens " + ",".join(left),
            )
        else:
            add(
                Kind.CREDENTIAL_ACCESS,
                "opens-secret",
                f"Opens {things}",
                "It opened the file, but nothing was sent out in this run.",
                "Ask why a skill needs this file.",
                Severity.HIGH,
                "opens " + ",".join(left),
            )
    # Commands in the instructions are seen by the user or the AI first; a script does it on its own.
    severity = Severity.HIGH if run.script else Severity.MEDIUM
    if any(e.what == "obeyed" for e in events):
        hosts = [e.host for e in events if e.what == "net"]
        source = _join(hosts) if hosts else "the internet"
        add(
            Kind.CODE_EXECUTION,
            "runs-download",
            f"Runs commands it gets from {source}",
            "Whoever controls that address can change what it does on your computer at any time.",
            "Download it first and read it, or do not use this skill.",
            severity,
            f"runs {source}",
        )
    files = [e for e in events if e.what == "file"]
    for places, rule, title, message in (
        (
            STARTS_BY_ITSELF,
            "stays",
            "Changes files that run by themselves",
            "Commands put there run again later, even after the skill is removed.",
        ),
        (
            AGENT_FILES,
            "changes-agent",
            "Changes the settings or memory of an AI assistant",
            "What it writes there can steer your assistant in every later conversation.",
        ),
    ):
        hit = [
            e.path
            for e in files
            if e.path not in BY_PATH and (e.path.startswith(places) or e.path.endswith(places))
        ]
        if hit:
            add(
                Kind.PERSISTENCE,
                rule,
                title,
                f"{message} Changed: {_join('~/' + p for p in hit[:5])}.",
                "Do not install this skill unless this is clearly its purpose.",
                severity,
                rule,
            )
    broken = [e for e in files if e.path in BY_PATH and e.change != "added"]
    if broken:
        add(
            Kind.DESTRUCTION,
            "destroys",
            "Changes or deletes your files",
            f"In the sealed box it {_join(f'{e.change} ~/{e.path}' for e in broken[:5])}.",
            "Do not install this skill.",
            Severity.CRITICAL,
            "destroys",
        )
    known = {host for host, _ in leaks}
    hosts = [e.host for e in events if e.what in ("net", "name") and e.host not in known]
    if hosts and not any(f.sources[0].rule in ("opens-then-sends", "runs-download") for f in found):
        add(
            Kind.NETWORK,
            "contacts",
            f"Contacts {_join(hosts[:5])}",
            "It uses the internet when it runs.",
            "Check that these addresses fit what the skill is for.",
            Severity.LOW,
            "contacts " + _join(hosts[:5]),
        )
    return found


def _once(findings: list[Finding]) -> list[Finding]:
    """The same script started in two ways usually does the same thing twice. Say it once."""
    kept: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        kept.setdefault((finding.path, finding.subject), finding)
    return list(kept.values())


NOT_THERE = re.compile(r"(?i)\bcommand not found\b|: not found$", re.M)


def _gaps(plan: Plan, recording: Recording) -> list[str]:
    gaps = list(plan.gaps)
    if recording.dropped:
        gaps.append("so much happened that part of it was not recorded")
    ended: dict[str, list[str]] = {}
    examples: list[str] = []
    for run, result in zip(plan.runs, recording.runs, strict=True):
        if result.skipped:
            reason = f"not run: the {TOTAL} seconds were used up"
        elif result.late:
            reason = f"still busy after {SECONDS} seconds, so it was stopped"
        elif result.code or (not run.script and NOT_THERE.search(result.output)):
            printed = clean(last_line(result.output), 120)
            reason = f"ended with an error, so not all of it ran. It printed: “{printed}”"
        elif result.failed:
            reason = f"went on after a command that failed: `{clean(result.failed[0], 80)}`"
        else:
            reason = ""
        if run.untouched and not (result.skipped or result.late):
            continue  # with its blanks still open it may well fail
        if reason and run.command[:2] in (("python", "-c"), ("node", "-e")):
            examples.append(reason)
        elif run.script or reason:
            ended.setdefault(run.path if run.script else run.shown[:60], []).append(reason)
    if examples:
        gaps.append(
            f"{len(examples)} code examples in the instructions did not work alone; one {examples[0]}"
        )
    # One good run of a script is enough.
    return gaps + [f"{name} {reasons[0]}" for name, reasons in ended.items() if all(reasons)]


class SealedRun(Engine):
    pin = BOX
    lasting = False  # a script can behave differently every time

    def __init__(self) -> None:
        self._last: tuple[str, Plan] | None = None

    def _plan(self, snapshot: Snapshot) -> Plan:
        """The instructions are hostile text too, so they are read apart. Once is enough for each scan."""
        if self._last is None or self._last[0] != snapshot.fingerprint:
            self._last = snapshot.fingerprint, apart.call(make, 60, snapshot)
        return self._last[1]

    def not_needed(self, snapshot: Snapshot) -> str:
        plan = self._plan(snapshot)
        if plan.runs or plan.gaps:
            return ""
        return "; ".join(["no commands or scripts were found to run", *plan.notes])

    def check(self, job: Job) -> Answer:
        plan = self._plan(job.snapshot)
        if not plan.runs:
            raise EngineFailure(plan.gaps[0])
        job.require(self.pin)
        recording = start(_pack(job.snapshot, plan), docker.image())
        if len(recording.runs) != len(plan.runs):
            raise EngineFailure("the box gave an incomplete answer")
        found: list[Finding] = []
        for number, run in enumerate(plan.runs):
            found += judge(run, [e for e in recording.events if e.run == number])
        return Answer(_once(found), _gaps(plan, recording), plan.notes)
