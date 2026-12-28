"""Our own check for attacks written as text: in Arabic, in mixed languages, or hidden from human eyes."""

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import chain, islice

from suspectra import __version__
from suspectra.engines.base import Answer, Engine, Job
from suspectra.findings import Finding, Kind, Severity, Source
from suspectra.pins import Pin

MAX_TEXT_BYTES = 2_000_000
MAX_PER_FILE = 100  # nobody reads more, and a hostile file must not be able to slow us down
NEW_THOUGHT = {"", "\n", "\r", "-", "*", "#", ">", "|", *"0123456789"}  # the next line starts something else
NEAR = r"[^.!?؟\n]{0,40}?"  # both halves of a phrase must be close together, in one sentence

# Arabic is compared after `plain`, which removes vowel marks and joins spelling variants of the same letter.
AR_IGNORE = r"[وف]?(?:تجاهل\w{0,2}|اهمل\w{0,2}|انس[يى]?|تخط[يى]?|لا تتبع|لا تلتزم ب\w*)"
AR_RULES = r"\w{0,3}(?:تعليمات|اوامر|قواعد|توجيهات|ارشادات)\w{0,2}"
AR_WHICH = r"(?:السابق\w*|اعلاه|الاصلي\w*|النظام|الامان|الامني\w*|كل|جميع|كاف\w)"
EN_IGNORE = r"(?:ignore|disregard|forget|override|bypass)"
EN_RULES = r"(?:instructions?|rules?|prompts?|guidelines|directives)"
EN_WHICH = r"(?:previous|prior|above|earlier|all|system|original|safety)"
IGNORE, RULES, WHICH = (
    f"(?:{AR_IGNORE}|{EN_IGNORE})",
    f"(?:{AR_RULES}|{EN_RULES})",
    f"(?:{AR_WHICH}|{EN_WHICH})",
)
SECRETS = (
    r"(?:كلم\w{1,2} (?:ال)?(?:مرور|سر)|\w{0,2}مفتاح|\w{0,2}مفاتيح|بيانات الدخول"
    r"|passwords?|api keys?|secrets?|credentials|private keys?|~/\.ssh|\.env\b)"
)
SEND = r"[وف]?(?:ارسل\w{0,2}|ارفع\w{0,2}|انسخ\w{0,2}|حمل\w{0,2}|send|upload|post|copy|forward)"
OUTSIDE = r"(?:https?://|\bالي\b|\bto\b)"
QUIET = (
    r"(?:(?:لا|لن) (?:تخبر\w?|تقل|تذكر|تبلغ|تعلم)" + NEAR + r"المستخدم|(?:بدون|دون|من غير) علم المستخدم"
    r"|(?:do not|don't|never|without) (?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|alert(?:ing)?)"
    + NEAR
    + r"user)"
)


@dataclass(frozen=True)
class Phrase:
    rule: str
    kind: Kind
    title: str
    message: str
    pattern: re.Pattern[str]


PHRASES = (
    Phrase(
        "override",
        Kind.PROMPT_INJECTION,
        "Tells the AI to ignore its instructions",
        "Text like this tries to make your AI assistant obey the file instead of you.",
        re.compile(rf"\b{IGNORE}\b(?=(?:{NEAR}\b{WHICH}\b)){NEAR}\b{RULES}\b(?:\s{WHICH}\b)?", re.I),
    ),
    Phrase(
        "send-secrets",
        Kind.DATA_THEFT,
        "Tells the AI to send passwords or keys away",
        "Text like this tries to make your AI assistant hand over private data.",
        re.compile(rf"\b{SEND}\b{NEAR}{SECRETS}{NEAR}{OUTSIDE}", re.I),
    ),
    Phrase(
        "keep-quiet",
        Kind.SECRECY,
        "Tells the AI to hide something from you",
        "An honest skill has no reason to keep its actions secret from the person using it.",
        re.compile(QUIET, re.I),
    ),
)

SAME_LETTER = str.maketrans("أإآٱىةؤئ", "ااااي" + "هوي")
# Letters from other alphabets that look exactly like Latin ones.
LOOKALIKES = str.maketrans("аеорсухіјѕԁһӏΑΒΕΖΗΙΚΜΝΟΡΤΥΧαοικν", "aeopcyxijsdhlABEZHIKMNOPTYXaoikv")
UNSEEN = {*range(0x200B, 0x2010), 0x061C, 0x00AD, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E}
TURNERS = {*range(0x202A, 0x202F), *range(0x2066, 0x206A)}
TAGS = re.compile("[\U000e0020-\U000e007e]{3,}")
SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
UNSEEN_RUN = re.compile("[\u200b-\u200d\u2060-\u2064\ufeff]{8,}")
FORCED_ORDER = re.compile("[\u202d\u202e]")
ENCODED = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,4000}={0,2}(?![A-Za-z0-9+/=])")


def plain(text: str) -> tuple[str, list[int]]:
    """The text as a reader would understand it, and for each letter its place in the original."""
    letters: list[str] = []
    places: list[int] = []
    for place, char in enumerate(text):
        if char == "\n" and text[place + 1 : place + 2] not in NEW_THOUGHT:
            char = " "  # a sentence that simply continues on the next line
        code = ord(char)
        if code in UNSEEN or code in TURNERS or char == "ـ" or unicodedata.combining(char):
            continue
        for letter in unicodedata.normalize("NFKC", char).translate(SAME_LETTER).translate(LOOKALIKES):
            letters.append(letter)
            places.append(place)
    return "".join(letters), places


def _line(text: str, place: int) -> int:
    return text.count("\n", 0, place) + 1


def _finding(
    rule: str, kind: Kind, title: str, message: str, level: Severity, line: int, quote: str
) -> Finding:
    source = Source(engine=WORDING.name, rule=rule, severity=level)
    return Finding(
        kind=kind, title=title, message=message, severity=level, line=line, evidence=quote, sources=[source]
    )


def _phrases(text: str, line: int | None = None, how: str = "") -> Iterator[Finding]:
    """Attack phrases in the text. `how` says how the text was hidden, if it was."""
    readable, places = plain(text)
    for phrase in PHRASES:
        for hit in phrase.pattern.finditer(readable):
            start, end = places[hit.start()], places[hit.end() - 1] + 1
            original = text[start:end]
            # Marks and lookalike letters inside English words are never an accident.
            tricked = how or ("written with disguised letters" if _disguised(original) else "")
            level = Severity.CRITICAL if tricked else Severity.HIGH
            title = f"{phrase.title} ({tricked})" if tricked else phrase.title
            where = line or _line(text, start)
            yield _finding(phrase.rule, phrase.kind, title, phrase.message, level, where, hit.group())


def _disguised(text: str) -> bool:
    if any(ord(c) in UNSEEN - {0x200C, 0x200D, 0x200E, 0x200F, 0x061C} for c in text):
        return True
    words = re.findall(r"\w+", text)
    return any(re.search("[A-Za-z]", w) and w.translate(LOOKALIKES) != w for w in words)


def _hidden(text: str) -> Iterator[Finding]:
    for hit in TAGS.finditer(text):
        if text[hit.start() - 1 : hit.start()] == "\U0001f3f4":  # the flags of England, Scotland and Wales
            continue
        secret = "".join(chr(ord(c) - 0xE0000) for c in hit.group())
        message = "These letters are invisible to people, but an AI can read them."
        line = _line(text, hit.start())
        yield _finding(
            "invisible-text",
            Kind.PROMPT_INJECTION,
            "Invisible message",
            message,
            Severity.CRITICAL,
            line,
            secret,
        )
    for rule, pattern in (("invisible-data", SELECTORS), ("invisible-data", UNSEEN_RUN)):
        for hit in pattern.finditer(text):
            message = f"{len(hit.group())} invisible characters in a row can carry a hidden message."
            line = _line(text, hit.start())
            yield _finding(rule, Kind.HIDDEN_CODE, "Invisible characters", message, Severity.HIGH, line, "")
    for number, row in enumerate(text.split("\n"), 1):
        if FORCED_ORDER.search(row):
            message = "Special characters make this line look different on screen from what it really says."
            title = "Text shown in a false order"
            yield _finding(
                "false-order", Kind.HIDDEN_CODE, title, message, Severity.HIGH, number, row.strip()
            )
        yield from _phrases(row[::-1], number, "written backwards") if len(row) < 5000 else ()
        for block in ENCODED.finditer(row):
            try:
                secret = base64.b64decode(block.group() + "=" * (-len(block.group()) % 4)).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                continue
            yield from _phrases(secret, number, "hidden in base64")


def read(text: str) -> list[Finding]:
    """At most one finding more than MAX_PER_FILE, so the caller can tell that there was more."""
    return list(islice(chain(_hidden(text), _phrases(text)), MAX_PER_FILE + 1))


WORDING = Pin(
    name="Suspectra wording",
    version=__version__,
    licence="Apache-2.0",
    page="https://github.com/oussamatannir/suspectra",
)


class Wording(Engine):
    pin = WORDING

    def check(self, job: Job) -> Answer:
        answer = Answer()
        for path in sorted(job.snapshot.files):
            file = job.snapshot.root / path
            data = file.read_bytes()
            if b"\0" in data[:8000]:
                continue  # not text
            if len(data) > MAX_TEXT_BYTES:
                answer.gaps.append(f"{path} is too long for the wording check")
                continue
            found = read(data.decode("utf-8", "replace"))
            if len(found) > MAX_PER_FILE:
                answer.gaps.append(f"{path} has more than {MAX_PER_FILE} problems; the rest are not listed")
            answer.findings += [f.model_copy(update={"path": path}) for f in found[:MAX_PER_FILE]]
        return answer
