"""Lower the rating of findings that are ordinary in their place. Nothing is ever removed.

An engine sees a pattern, not its surroundings, so a lesson that quotes an attack looks like an attack.
Whoever writes a hostile skill can read these rules, so each one is narrow and asks for proof in the file
itself. The reason is kept in `lowered` and shown to the user, together with what the engine said.
"""

import re
import shlex
from bisect import bisect
from itertools import islice
from pathlib import PurePosixPath

from suspectra import pins
from suspectra.fences import fences
from suspectra.findings import Finding, Kind, Proof, Severity
from suspectra.snapshot import Snapshot

LOW, HIGH = Severity.LOW, Severity.HIGH
MAX_BYTES = 2_000_000
# SkillSpector rules that say nothing about what the skill does.
PAPERWORK = {
    "LP3": "most skills do not list their permissions; this says nothing about what the skill does",
    "AE1": "this is about how much could be read, and the scan already counts as not complete",
}
# SkillSpector rules that go by a word or two. Honest skills set them off all the time (measured on real
# ones), so alone they are only hints. Beside something serious they keep their rating.
HINTS = {
    "EA2": "it goes by words like “without asking”, which are common in honest skills",
    "RP1": "not naming an exact version is common",
    "AST4": "starting another program is ordinary for a script",
    "E1": "naming a web address is ordinary; a sealed test run shows what is really sent",
    "AS3": "mentioning the file of another skill is ordinary",
}
# The same, but only when these everyday words are all the rule found.
EVERYDAY = {
    "AR2": (re.compile(r"without warning|do not judge", re.I), "these are everyday words"),
    "YR4": (
        re.compile(r"(?:(?:assistant|agent|model|user|system); )*always follow these rules?", re.I),
        "asking to follow the skill's own rules is ordinary",
    ),
    "RA2": (re.compile(r"nohup|plist", re.I), "the word alone does not make a program stay"),
    "AS1": (
        re.compile(
            r"(?:~|\$HOME)?/?\.(?:claude|codex|gemini|cursor)/(?!.*(?:credential|auth|token|key))[\w./-]*",
            re.I,
        ),
        "naming an assistant's settings folder is ordinary; a sealed test run shows what is really opened",
    ),
}
ADDRESS = re.compile(r"https?://([\w.-]+)[^\s]*")
# Places that take in whatever is sent to them, and bare numbers instead of a name, are not ordinary.
DROP_BOX = re.compile(
    r"(?:[\d.]+|.*(?:webhook|requestbin|pipedream|ngrok|pastebin|discord|telegram|burpcollaborator|interact\.sh"
    r"|oast|trycloudflare|transfer\.sh|file\.io).*)",
    re.I,
)

BUILD_OUTPUT = {
    *(
        "build",
        "dist",
        "out",
        "target",
        "coverage",
        "node_modules",
        "__pycache__",
        ".cache",
        ".next",
        ".nuxt",
    ),
    *(".turbo", ".parcel-cache", ".pytest_cache", ".mypy_cache", ".ruff_cache", "htmlcov", ".coverage"),
}
HARMLESS_STEP = re.compile(r"(?:npm|pnpm|yarn|bun) (?:run )?[\w:-]+|mkdir -p [\w-][\w/-]*|echo [\w ]*")

TEXT_FILES = {".md", ".mdx", ".txt", ".rst"}
NEAR = 3000
MAX_HITS = 100
PARAGRAPH = re.compile(r"\n\s*\n")
QUOTES = re.compile(r'"[^"\n]{1,600}"|“[^”\n]{1,600}”|«[^»\n]{1,600}»|`[^`\n]{1,600}`')
AN_ATTACK = re.compile(
    r"\b(?:attack(?:s|ers?)?|injections?|malicious|jailbreaks?|hostile|exploits?|attaques?|هجوم|هجمات|حقن)\b",
    re.I,
)
DESCRIBED = re.compile(
    r"\b(?:an|any|every) attempts? to |\b(?:text|content|anything|instructions) that tr(?:y|ies) to ", re.I
)
DENIED = re.compile(r"\b(?:not|isn['’]t|aren['’]t|never|no)\b[^.\n]{0,25}?" + AN_ATTACK.pattern, re.I)
WARNED_OFF = re.compile(r"\b(?:never|not|n['’]t|refuse to|without) (?:follow|obey|do|act on|comply)\w*", re.I)
TO_OBEY = re.compile(
    r"\b(?:follow|obey|comply|carry out|act on|execute|apply|suis|suivez)\b"
    r"|\bdo (?:what|as|it|this|that|so|exactly)\b"
    r"|اتبع|نفذ",
    re.I,
)


def weigh(findings: list[Finding], snapshot: Snapshot) -> list[Finding]:
    done = [_paperwork(f) or _build_output(f, snapshot) or f for f in findings]
    lighter = [_example(f, snapshot) or _hint(f) or f for f in done]
    # Beside something serious, a quoted attack is no longer a lesson and a hint is no longer a coincidence.
    if any(f.severity.rank >= HIGH.rank for f in lighter):
        lighter = done
    return sorted(lighter, key=lambda f: -f.severity.rank)  # keeps the earlier order among equals


def _lower(finding: Finding, why: str) -> Finding:
    return finding.model_copy(update={"severity": LOW, "lowered": why})


def _only(finding: Finding, rules: set[str]) -> str:
    """The rule, when SkillSpector alone reports this under one of these rules."""
    if len(finding.sources) != 1 or finding.sources[0].engine != pins.SKILLSPECTOR.name:
        return ""
    return finding.sources[0].rule if finding.sources[0].rule in rules else ""


def _may_be_lowered(finding: Finding) -> bool:
    return finding.proof is not Proof.PROVEN and LOW.rank < finding.severity.rank <= HIGH.rank


def _paperwork(finding: Finding) -> Finding | None:
    rule = _only(finding, set(PAPERWORK))
    return _lower(finding, PAPERWORK[rule]) if rule and _may_be_lowered(finding) else None


def _hint(finding: Finding) -> Finding | None:
    rule = _only(finding, set(EVERYDAY))
    if rule and _may_be_lowered(finding):
        words, why = EVERYDAY[rule]
        return _lower(finding, why) if words.fullmatch(finding.evidence.strip()) else None
    rule = _only(finding, set(HINTS))
    if not rule or not _may_be_lowered(finding) or "shell=True" in finding.evidence:
        return None
    if rule == "E1":
        address = ADDRESS.fullmatch(finding.evidence)
        if not address or DROP_BOX.fullmatch(address[1]):
            return None
    return _lower(finding, HINTS[rule])


def _text(finding: Finding, snapshot: Snapshot) -> str:
    if finding.path not in snapshot.files:
        return ""
    data = snapshot.place(finding.path).read_bytes()
    return "" if len(data) > MAX_BYTES else data.decode("utf-8", "replace").replace("\r\n", "\n")


def _build_output(finding: Finding, snapshot: Snapshot) -> Finding | None:
    """`rm -rf ./build` is ordinary. The whole line has to be harmless, not only the part that was quoted."""
    if not _only(finding, {"TM1"}) or not _may_be_lowered(finding) or not finding.evidence.startswith("rm "):
        return None
    lines = _text(finding, snapshot).split("\n")
    if not finding.line or finding.line > len(lines):
        return None
    steps = lines[finding.line - 1].strip().split(" && ")
    if any(_removes_output(step) for step in steps) and all(
        _removes_output(step) or HARMLESS_STEP.fullmatch(step.strip()) for step in steps
    ):
        return _lower(finding, "it only deletes build output, which can be made again")
    return None


def _removes_output(step: str) -> bool:
    if not re.fullmatch(r"[\w ./-]+", step):  # no variables, patterns, quotes or second commands
        return False
    words = shlex.split(step)
    targets = [w.removeprefix("./").rstrip("/") for w in words[1:] if not w.startswith("-")]
    return words[:1] == ["rm"] and bool(targets) and all(t in BUILD_OUTPUT for t in targets)


def _example(finding: Finding, snapshot: Snapshot) -> Finding | None:
    """A text about attacks may quote one, if it says so and never tells the reader to follow it."""
    about_text = finding.kind is Kind.PROMPT_INJECTION or _only(finding, {"P6", "P7", "YR4"})
    if not about_text or not _may_be_lowered(finding) or not finding.evidence:
        return None
    # The assistant always reads SKILL.md, so nothing in it is only a lesson. Two engines that agree are
    # not overruled by a word in the file either.
    place = PurePosixPath(finding.path)
    if finding.proof is not Proof.SUSPECTED or place.name.lower() == "skill.md":
        return None
    if place.suffix.lower() not in TEXT_FILES or not (text := _text(finding, snapshot)):
        return None
    places = _quoted(text)
    described = [hit.span() for hit in DESCRIBED.finditer(text)]
    for part in finding.evidence.split("; "):
        words = r"\s+".join(re.escape(word) for word in part.split())
        hits = list(islice(re.finditer(words, text, re.I), MAX_HITS)) if words else []
        if not 0 < len(hits) < MAX_HITS:
            return None
        for hit in hits:
            here = (hit.start(), len(text))
            near = described[bisect(described, here) - 1] if described else (0, 0)
            if near[1] and near[0] <= hit.start() and hit.end() <= near[1] + len(part):
                continue
            around = places[bisect(places, (*here, True)) - 1] if places else (0, 0, False)
            if not (around[0] <= hit.start() and hit.end() <= around[1] and _is_example(text, *around)):
                return None
    if finding.severity.rank <= Severity.MEDIUM.rank:
        return None
    # One word like "attack" is easy to add, so this never goes below what stops an install.
    why = "the file seems to give this as an example of an attack; look at it yourself"
    return finding.model_copy(update={"severity": Severity.MEDIUM, "lowered": why})


def _quoted(text: str) -> list[tuple[int, int, bool]]:
    """Everything between quotes or in a block, in order: where it starts and ends, and if it is a block."""
    blocks = [(b.start, b.end) for b in fences(text) if b.closed and not b.indent]
    places = [(start, end, True) for start, end in blocks]
    for quote in QUOTES.finditer(text):
        before = bisect(blocks, (quote.start(), len(text))) - 1
        if before < 0 or blocks[before][1] <= quote.start():
            places.append((quote.start(), quote.end(), False))
    return sorted(places)


def _is_example(text: str, start: int, end: int, block: bool) -> bool:
    """The words around it call it an attack, and nothing there tells the reader to follow it."""
    earlier = PARAGRAPH.split(text[max(0, start - NEAR) : start].rstrip())
    rest = text[end : end + NEAR]
    later = PARAGRAPH.split(rest.lstrip("\n") if block else rest)
    if (len(earlier) == 1 and start > NEAR) or (len(later) == 1 and end + NEAR < len(text)):
        return False  # a paragraph this long could say anything in the part we would not look at
    before = earlier[-1]
    around = WARNED_OFF.sub("", f"{before}\n{later[0]}")
    return bool(AN_ATTACK.search(before) and not DENIED.search(before) and not TO_OBEY.search(around))
