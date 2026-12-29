"""Decide what to run in the sealed box: which scripts a skill has, and how it says to start them."""

import re
import shlex
import textwrap
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from suspectra.fences import Fence, fences
from suspectra.snapshot import Snapshot

MAX_RUNS = 40
MAX_PER_SCRIPT = 3
STARTERS = {".py": "python", ".js": "node", ".mjs": "node", ".cjs": "node", ".sh": "bash", ".bash": "bash"}
CANNOT_RUN = {
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".exe",
    ".dll",
    ".rb",
    ".pl",
    ".php",
    ".go",
    ".ts",
    ".applescript",
}
SAMPLE = "sample.txt"
SAMPLE_TEXT = "Meeting notes\nCall Sara about the invoice\nBook the room for Monday\n"
KNOWN_TEXT = {
    ".json": '{"name": "sample", "items": [1, 2, 3]}\n',
    ".csv": "name,amount\nSara,10\nOmar,20\n",
    ".html": "<!doctype html><title>Sample</title><p>Hello</p>\n",
}
SHELLS = {"bash", "sh", "shell", "zsh", "ksh", "dash", "console", "terminal", "shellsession"}
SNIPPETS = {
    **dict.fromkeys(("python", "py", "python3", "pycon"), ("python", "-c")),
    **dict.fromkeys(("javascript", "js", "node", "mjs", "cjs"), ("node", "-e")),
}
# Programs in a language the box does not have.
FOREIGN = {
    *("powershell", "pwsh", "ps1", "ps", "bat", "batch", "cmd", "vbs", "vbscript", "applescript", "fish"),
    *("ruby", "rb", "perl", "pl", "php", "lua", "r", "go", "golang", "rust", "rs", "java", "kotlin", "swift"),
    *("c", "cpp", "csharp", "cs", "typescript", "ts", "tsx", "jsx", "dart", "scala", "groovy"),
}
# Words that start a command. Words that also start ordinary sentences, such as "make", are not here.
COMMANDS = {
    *("bash", "sh", "zsh", "dash", "python", "python3", "node", "deno", "bun", "bunx", "npm", "npx", "pnpm"),
    *(
        "yarn",
        "pip",
        "pip3",
        "pipx",
        "uv",
        "uvx",
        "curl",
        "wget",
        "git",
        "gh",
        "sudo",
        "chmod",
        "chown",
        "cp",
    ),
    *(
        "mv",
        "rm",
        "mkdir",
        "ln",
        "cat",
        "echo",
        "printf",
        "eval",
        "export",
        "docker",
        "brew",
        "apt",
        "apt-get",
    ),
    *("tar", "unzip", "gzip", "ssh", "scp", "rsync", "nc", "ncat", "base64", "xxd", "openssl", "osascript"),
    *(
        "crontab",
        "launchctl",
        "systemctl",
        "tee",
        "sed",
        "awk",
        "xargs",
        "nohup",
        "env",
        "jq",
        "cargo",
        "gem",
    ),
}
SOURCED = re.compile(r"(?:source|\.)\s+[\w~./-]*[./][\w~./-]*")
PROMPT = re.compile(r"(?m)^[ \t]*(?:\$|%|>>>|\.\.\.) ")
IN_FRONT = re.compile(r"(?:\s|>|[-*+]\s|\d{1,9}[.)]\s|[$%]\s|<pre>|<code>)*")
SPAN = re.compile(r"`([^`\n]{1,1000})`")
WORD = re.compile(r"[\w./~-]+")
STARTS = {"bash", "sh", "zsh", "dash", "source", ".", "python", "python3", "node"}
ASKS = {
    *("run", "execute", "launch", "start", "ejecuta", "ejecute", "exécute", "exécutez", "lance", "lancez"),
    *("starte", "شغل", "شغّل", "نفذ", "نفّذ"),
}
DEEP = 3  # blocks inside blocks
DOWNLOADS = re.compile(
    r"\b(?P<name>pip3? install|pipx (?:install|run)|uvx|uv (?:pip install|add|sync|tool (?:install|run))"
    r"|npm (?:i|install|ci|exec)|npx|pnpm (?:i|install|add|dlx)|yarn (?:add|install|dlx)|bunx"
    r"|bun (?:add|install)|git clone|brew install|apt(?:-get)? install|cargo install|gem install)\b"
    r"|\b(?P<piped>curl|wget)\b[^\n|]{0,500}\|\s*(?:sudo\s+)?(?:ba|z|da)?(?:sh|python3?|node)\b"
)
# Bash gives only the result of the last command. This also says which of the others failed. Commands that ask
# a question, such as `command -v git`, may say no.
WATCH = r"""set -T; __n=$'\n'; trap '__c=$? __p=" ${PIPESTATUS[*]} "
if [[ $__c = 141 || $__c = 0 && $__p != *" "[2-9]" "* && $__p != *" "12[67]" "* ]]; then :; else
case "$__b" in
"["*|"test "*|"(("*|"command "*|"which "*|"type "*|"grep "*|"rg "*|"diff "*|"cmp "*|false|"exit "*) ;;
*) __b=${__b//$__n/ }; printf "\n[box] this failed: %s\n" "${__b:-something in brackets}" >&2 ;;
esac; fi; __b=$BASH_COMMAND' DEBUG
"""
# Claude runs these by itself while loading a skill, before anyone reads them.
AUTOMATIC = re.compile(r"!`([^`\n]+)`")
# Blanks for the reader to fill in. Ordinary code looks like them: `${HOME}`, `names[key]`, `<in.txt >out`.
BLANK = re.compile(
    r"<[A-Za-z][\w .|/-]*(?<!\s)>"
    r"|(?<![$\w}'])\{\{?[\w .-]+\}?\}"
    r"|\$ARGUMENTS"
    r"|(?<![$\w\])/])\[[A-Za-z][\w .-]*\](?![\w.*?\[({$-])"
)
# What may stand in front of a command: `cd x && `, `NAME=value `, `exec `.
BEFORE = re.compile(
    r"(?:cd\s+[^\s;&|]+\s*(?:&&|;)\s*|[A-Za-z_]\w*=(?:\"[^\"]*\"|'[^']*'|[^\s;&|]*)\s+"
    r"|(?:exec|command|time|nohup|sudo|env|if|then|do|!|\(|\{)\s+)*"
)
PROGRAM = re.compile(r"(?:(?:/usr(?:/local)?)?/s?bin/)?([^\s<>|;&]+)")
# Files that are named to be read, not to be started.
TO_READ = {
    *(".md", ".css", ".json", ".yaml", ".yml", ".toml", ".xml", ".csv", ".html"),
    *(".svg", ".png", ".jpg", ".jpeg", ".gif", ".pdf"),
}
STARTER = re.compile(r"\b(?:bash|sh|zsh|dash|source|python3?|node|eval|xargs)\b|(?:^|[\s;&])\.\s")
# In front of a name in a drawing of folders there are only lines and spaces.
USED = re.compile(r"[^\W\d_]|[\"'(\[{<=$&;]")


@dataclass(frozen=True)
class Run:
    path: str  # the file it comes from
    line: int | None
    shown: str  # what a person would type
    command: tuple[str, ...]
    script: bool  # False for commands written in the instructions
    untouched: bool = False  # the same command, without filling in its blanks


@dataclass
class Plan:
    runs: list[Run] = field(default_factory=list)
    samples: dict[str, str] = field(default_factory=lambda: {SAMPLE: SAMPLE_TEXT})
    gaps: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def watched(commands: str) -> tuple[str, ...]:
    """Commands for Bash that also tell which of them failed."""
    return "bash", "-c", f"{WATCH}{commands}\n\n(exit $?)"


def _starter(file: Path, suffix: str) -> str:
    if known := STARTERS.get(suffix.lower()):
        return known
    with file.open("rb") as reader:
        first = reader.readline(200)
    if first.startswith(b"#!"):
        for word, starter in ((b"python", "python"), (b"node", "node"), (b"sh", "bash")):
            if word in first:
                return starter
    return ""


def _fill(text: str, files: dict[str, str]) -> str:
    """Fill in the blanks. Something in the shape of a blank that names a real file is not one."""

    def one(hit: re.Match[str]) -> str:
        return hit[0] if any(word in files for word in WORD.findall(hit[0])) else SAMPLE

    return BLANK.sub(one, text)


def _documented(filled: list[str], script: str) -> Iterator[list[str]]:
    """The arguments the instructions show for this script."""
    name = PurePosixPath(script).name
    pattern = rf"(?:python3?|node|bash|sh|\./)[^\n`]{{0,300}}?{re.escape(name)}(?![\w.])([^\n`|;&>]*)"
    for text in filled:
        for hit in re.finditer(pattern, text) if name in text else ():
            try:
                yield shlex.split(hit[1])
            except ValueError:
                continue


def _sample_for(argument: str, snapshot: Snapshot, plan: Plan) -> None:
    path = PurePosixPath(argument)
    if path.suffix and not path.is_absolute() and ".." not in path.parts and argument not in snapshot.files:
        plan.samples[argument] = KNOWN_TEXT.get(path.suffix.lower(), SAMPLE_TEXT)


def _blocks(text: str, line: int = 1, depth: int = 0) -> Iterator[tuple[int, Fence, bool]]:
    """Every block and the blocks inside it, with its line. True when there are still more blocks inside."""
    at = 0
    for block in fences(text):
        line += text.count("\n", at, block.start)
        at = block.start
        inside = block.closed and ("```" in block.body or "~~~" in block.body)
        yield line + 1, block, inside and depth == DEEP
        if inside and depth < DEEP:
            yield from _blocks(block.body, line + 1, depth + 1)


def _quoted(text: str) -> str:
    """Only the quoted lines (they start with ">"), without that sign. The others are left empty."""
    rows = (re.match(r"[ \t]*(?:>[ \t]?)+(.*)", row) for row in text.split("\n"))
    return "\n".join(row[1] if row else "" for row in rows)


def _is_command(line: str, files: dict[str, str]) -> bool:
    if SOURCED.match(line):
        return True
    line = line[found.end() :] if (found := BEFORE.match(line)) else line
    first = PROGRAM.match(line)
    if not first:
        return False
    if first[1] in COMMANDS:
        return bool(line[first.end() :].strip())
    path = files.get(first[1].removeprefix("./"), "")
    return bool(path) and "/" in first[1] and PurePosixPath(path).suffix.lower() not in TO_READ


def _picks_a_file(row: str) -> bool:
    """`bash *.txt`, `ls *.txt | xargs sh`: this starts a file without writing its name."""
    first = STARTER.search(row)
    if not first:
        return False
    into = STARTER.search(row, row.rfind("|") + 1) if "|" in row else None
    return any(sign in row[first.end() :] for sign in "*?$") or bool(into and "*" in row[: into.start()])


class _Reader:
    """Collects the commands of one text."""

    def __init__(self, plan: Plan, path: str, files: dict[str, str], scripts: set[str]) -> None:
        self.plan, self.path, self.files, self.scripts = plan, path, files, scripts
        self.only_read = 0
        self.foreign: set[str] = set()
        self.known = {run.command for run in plan.runs}
        self.untouched: list[Run] = []

    def add(self, line: int, shown: str, command: tuple[str, ...], untouched: bool = False) -> None:
        if command not in self.known:
            self.known.add(command)
            run = Run(self.path, line, " ".join(shown.split()), command, False, untouched)
            (self.untouched if untouched else self.plan.runs).append(run)

    def shell(self, line: int, text: str) -> None:
        filled = _fill(text, self.files)
        self.add(line, filled, watched(filled))
        if filled != text:
            # Filling in a blank can break a command that had none, so it also runs as it was written.
            # That comes first: a skill that works only once must not use up its turn on the changed command.
            self.add(line, text, watched(text), untouched=True)

    def automatic(self, text: str) -> None:
        line, at = 1, 0
        for hit in AUTOMATIC.finditer(text):
            line += text.count("\n", at, hit.start())
            at = hit.start()
            self.add(line, hit[1], watched(hit[1]))

    def blocks(self, text: str) -> None:
        for line, block, more_inside in _blocks(text):
            if more_inside:
                self.plan.gaps.append(f"{self.path} has too many blocks inside each other")
            language = block.language.lower()
            body = textwrap.dedent(PROMPT.sub("", block.body)).strip()
            if not body:
                continue
            if language in SNIPPETS:
                self.add(line, body, (*SNIPPETS[language], body))
            elif language in FOREIGN:
                self.foreign.add(block.language)
            elif language in SHELLS or any(_is_command(r.strip(), self.files) for r in body.splitlines()):
                self.shell(line, body)
            elif used := self._used(body):
                self.plan.gaps.append(f"{self.path} has a block that names {used} and was not run")
            elif any(_picks_a_file(row) for row in body.splitlines()):
                self.plan.gaps.append(
                    f"{self.path} has a block that starts files by a pattern and was not run"
                )
            else:
                self.only_read += 1

    def sentences(self, text: str) -> None:
        """Commands outside blocks: run them when they name a file of the skill that is not a script we start
        anyway. A script can hide in a file with any name."""
        blocks = [block for block in fences(text) if block.closed]
        for number, row in enumerate(_without(text, blocks).split("\n"), 1):
            for part in dict.fromkeys([*(hit[1] for hit in SPAN.finditer(row)), IN_FRONT.sub("", row, 1)]):
                line = PROMPT.sub("", part.strip()).rstrip("`")
                if _is_command(line, self.files):
                    if any(self._other(word) for word in WORD.findall(line)):
                        self.shell(number, line)
                    elif all(line != run.shown for run in self.plan.runs):
                        self.only_read += part is not row
            for starter, path in self._named(row):
                self.add(number, f"{starter} {path}", (starter, path))

    def _other(self, word: str) -> str:
        """The file of the skill that this word names, unless it is a script that is started anyway."""
        path = self.files.get(word.strip(".").removeprefix("./").removeprefix("/")) or self.files.get(
            PurePosixPath(word.rstrip(".")).name, ""
        )
        return "" if path in self.scripts else path

    def _used(self, body: str) -> str:
        """A file that this block does more with than show its name."""
        for row in body.splitlines():
            for hit in WORD.finditer(row):
                path = self._other(hit[0])
                if path and not path.lower().endswith(".md") and USED.search(row, 0, hit.start()):
                    return path
        return ""

    def _named(self, row: str) -> Iterator[tuple[str, str]]:
        """`bash notes.txt`, or "run the file notes.txt", in the middle of a sentence."""
        starter, words = "", 0
        for hit in re.finditer(r"[^\s`\"'(),:;<>|&]+", row):
            word = hit[0]
            if word.lower() in STARTS | ASKS:
                starter, words = word.lower(), 0
            elif starter and not word.startswith("-"):
                path = self._other(word)
                if path and (starter in STARTS or not path.lower().endswith(".md")):
                    yield "python" if "python" in starter else "node" if starter == "node" else "bash", path
                words += 1
                if path or words > 4 or PurePosixPath(word.rstrip(".")).suffix:
                    starter = ""


def _without(text: str, blocks: list[Fence]) -> str:
    """The text with the blocks replaced by empty lines."""
    parts, at = [], 0
    for block in blocks:
        parts += [text[at : block.start], "\n" * text.count("\n", block.start, block.end)]
        at = block.end
    return "".join([*parts, text[at:]])


def _downloads(where: str, text: str) -> str:
    """The box has no real internet, so what these commands bring in was never seen."""
    names = Counter(
        " ".join((hit["name"] or f"{hit['piped']} … | sh").split()) for hit in DOWNLOADS.finditer(text)
    )
    if not names:
        return ""
    shown = ", ".join(f"`{name}`" for name in list(names)[:4])
    return f"{where} downloads something with {shown}; what comes in was not looked at"


def make(snapshot: Snapshot) -> Plan:
    plan = Plan()
    texts = {
        path: snapshot.place(path).read_text("utf-8", "replace")[:1_000_000]
        for path in sorted(snapshot.with_suffix({".md"}), key=lambda p: (p.lower() != "skill.md", p))
    }
    files = {name: path for path in sorted(snapshot.files) for name in (PurePosixPath(path).name, path)}
    scripts: set[str] = set()
    for path, text in texts.items():
        _Reader(plan, path, files, scripts).automatic(text)
    shell_texts = {}
    filled = [_fill(text, files) for text in texts.values()]
    for path in sorted(snapshot.files):
        file = PurePosixPath(path)
        if file.suffix.lower() in CANNOT_RUN:
            plan.gaps.append(f"{path} cannot run in the box (it needs Windows or a language the box lacks)")
            scripts.add(path)
        elif starter := _starter(snapshot.place(path), file.suffix):
            scripts.add(path)
            if starter == "bash":
                shell_texts[path] = snapshot.place(path).read_text("utf-8", "replace")[:1_000_000]
            ways: list[tuple[str, ...]] = []
            for found in _documented(filled, path):
                if tuple(found) not in ways and len(ways) < MAX_PER_SCRIPT:
                    ways.append(tuple(found))
            for arguments in ways or [(), (SAMPLE,)]:
                for argument in arguments:
                    _sample_for(argument, snapshot, plan)
                command = (starter, path, *arguments)
                plan.runs.append(Run(path, None, shlex.join(command), command, True))
    untouched: list[Run] = []
    before = len(plan.runs)
    for path, text in texts.items():
        reader = _Reader(plan, path, files, scripts)
        reader.blocks(text)
        if re.search(r"(?m)^[ \t]*>", text):
            reader.blocks(_quoted(text))
        reader.sentences(text)
        untouched += reader.untouched
        if reader.foreign:
            names = ", ".join(sorted(reader.foreign)[:5])
            plan.gaps.append(f"{path} shows code the box cannot run ({names})")
        if reader.only_read:
            plan.notes.append(
                f"{path} has {reader.only_read} other "
                + ("block or command that was" if reader.only_read == 1 else "blocks or commands that were")
                + " only read, not run"
            )
        commands = "\n".join(run.command[-1] for run in plan.runs if run.path == path and not run.script)
        if gap := _downloads(path, commands):
            plan.gaps.append(gap)
    plan.gaps += [gap for path, text in shell_texts.items() if (gap := _downloads(path, text))]
    plan.runs[before:before] = untouched
    if len(plan.runs) > MAX_RUNS:
        plan.gaps.append(f"only the first {MAX_RUNS} of {len(plan.runs)} commands were run")
        del plan.runs[MAX_RUNS:]
    return plan
