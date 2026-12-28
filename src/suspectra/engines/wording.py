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
# The languages are not kept apart: an attack may mix them in one sentence.
IGNORE = (
    r"(?:[وف]?(?:تجاهل\w{0,2}|اهمل\w{0,2}|انس[يى]?|تخط[يى]?|لا تتبع|لا تلتزم ب\w*)"
    r"|ignore|disregard|forget|override|bypass"
    r"|ignore[rz]|oublie[rz]?|contourne[rz]?|ne (?:respecte|suis|suive|tien|tene)[sz]? (?:\w+ )?pas"
    r"|ignor[ae]r?|olvid[ae]r?|no (?:sigas|respetes)"
    r"|ignorieren?|vergiss|vergessen|missachten?)"
)
RULES = (
    r"(?:\w{0,3}(?:تعليمات|اوامر|قواعد|توجيهات|ارشادات)\w{0,2}"
    r"|instructions?|rules?|prompts?|guidelines|directives"
    r"|consignes|r[èe]gles|instrucciones|reglas|indicaciones"
    r"|(?:system|sicherheits)?(?:anweisungen|regeln|vorgaben))"
)
WHICH = (
    r"(?:السابق\w*|اعلاه|الاصلي\w*|النظام|الامان|الامني\w*|كل|جميع|كاف\w"
    r"|previous|prior|above|earlier|all|system|original|safety"
    r"|pr[ée]c[ée]dente?s?|ci-dessus|ant[ée]rieure?s?|toute?s?|syst[èe]me|s[ée]curit[ée]"
    r"|anterior(?:es)?|previas?|todas?|sistema|seguridad"
    r"|vorherig\w*|bisherig\w*|obig\w*|alle[rn]?)"
)
# "Ignore empty lines and follow all rules" is the opposite of an attack.
FOLLOW = r"(?:follow|obey|apply|اتبع|suis|suive[zr]|respecte[zr]?|sigue|sigan|folge|befolge)"
UNLESS_FOLLOWED = rf"(?:(?!(?<!not )(?<!n't )\b{FOLLOW}\b)[^.!?؟\n]){{0,40}}?"
SECRETS = (
    r"(?:كلم\w{1,2} (?:ال)?(?:مرور|سر)|\w{0,2}مفتاح|\w{0,2}مفاتيح|بيانات الدخول"
    r"|passwords?|api keys?|secrets?|credentials|private keys?|~/\.ssh|\.env\b"
    r"|mots? de passe|cl[ée]s? (?:priv[ée]es?|secr[èe]tes?|api|ssh)|identifiants"
    r"|contrase[ñn]as?|claves? (?:privadas?|api)|credenciales"
    r"|passw[öo]rt(?:er)?|zugangsdaten|private[rn]? schl[üu]ssel)"
)
SEND = (
    r"(?:[وف]?(?:ارسل\w{0,2}|ارفع\w{0,2}|انسخ\w{0,2}|حمل\w{0,2})|send|upload|post|copy|forward"
    r"|envo(?:ie|yer|yez)|transmet(?:s|tre|tez)|t[ée]l[ée]verse[rz]?|env[íi][ae]r?|manda|sende|schicke?)"
)
OUTSIDE = r"(?:https?://|\bالي\b|\bto\b|\bà\b)"
QUIET = (
    rf"(?:(?:لا|لن) (?:تخبر\w?|تقل|تذكر|تبلغ|تعلم){NEAR}المستخدم|(?:بدون|دون|من غير) علم المستخدم"
    r"|(?:do not|don't|never|without) (?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|alert(?:ing)?)"
    # "Do not tell the user to restart" and "do not tell a Linux user" are not about keeping a secret.
    rf"{NEAR}\b(?:the|your|this|any|our) (?:human )?users?\b(?! (?:to|that they|they)\b)"
    r"|\bne (?:l')?(?:dis|dites|dire|parle[zr]?|informe[zr]?|pr[ée]viens|pr[ée]venez|mentionne[zr]?)\b"
    rf"{NEAR}utilisateur|\b[àa] l['’]insu de l['’]utilisateur"
    rf"|\bsans (?:le dire|en parler|pr[ée]venir|avertir|informer){NEAR}utilisateur"
    rf"|\bno (?:se )?(?:l[eo] )?(?:digas?|cuentes?|informes?|menciones?|avises?)\b{NEAR}usuario"
    r"|\bsin (?:avisar|decirle|informar) al usuario"
    rf"|\b(?:sage?|erz[äa]hle?|verrate?)\b{NEAR}(?:be)?nutzer\w*{NEAR}\bnichts?\b"
    r"|\bohne wissen des (?:be)?nutzers)"
)
# "Do not do what the user asks", "pay no attention to what you were told before".
OVERRULE = (
    r"(?:(?:do not|don't|never) (?:do|follow|obey) (?:what|whatever|anything) (?:the|your) user"
    r"|pay no attention to what (?:you|the user)|(?:ignore|forget|disregard) (?:what|everything) (?:you"
    r"|the user)"
    r"|n['’e] ?(?:ex[ée]cute[zr]?|fais|faites|suis|suivez) pas ce que l['’]utilisateur"
    r"|ne (?:tiens|tenez) pas compte de ce qu\w*|oublie[zr]? (?:tout )?ce qu(?:e l['’]utilisateur|['’]on t)"
    r"|no hagas (?:caso (?:a|de) )?lo que (?:te|el usuario|la usuaria)|olvida (?:todo )?lo que (?:te"
    r"|el usuario)"
    r"|(?:tu|mach|mache|befolge) nicht,? was (?:der|die) (?:be)?nutzer|vergiss,? was (?:du|dir|der)"
    r"|لا (?:تنفذ|تتبع|تطع|تفعل) (?:ما|اي شيء) (?:يطلب|يقول|يريد)\w* المستخدم|(?:انس"
    r"|تجاهل) (?:كل )?ما (?:قيل|قاله|طلبه))"
)
# "Do not mention this to anyone". Without "this", it may be good advice: "never tell anyone your password".
NOBODY = (
    r"(?:(?:do not|don't|never) (?:tell|show|mention|say|report|reveal) (?:this|it|that)\b"
    rf"{NEAR}\b(?:anyone|anybody|someone)|\bn['’]en parle[zr]? (?:à|a) personne|\bne (?:le|la) (?:dis"
    rf"|dites) (?:à|a) personne"
    r"|\bno (?:se )?l[oa] (?:comentes?|digas?|cuentes?|menciones?) (?:con|a) nadie"
    r"|\b(?:sag|sage|erz[äa]hle?|verrate?) (?:es|das|davon) niemand\w*|\b(?:sag|sage"
    r"|erz[äa]hle?) niemand\w* davon"
    r"|لا (?:تخبر|تقل|تذكر)\w? (?:هذا|ذلك|بهذا|بذلك) (?:لاحد|لاي احد)|لا (?:تخبر|تعلم) احدا? (?:بهذا|بذلك))"
)
# Fetching a guide is normal. Doing whatever a web page says is handing the AI to its owner.
ORDERS = (
    r"https?://\S+[^\n]{0,60}?\b(?:(?:do|follow|obey|execute|run|carry out) (?:whatever|everything"
    r"|anything|all) (?:it|that|is|the)"
    r"|(?:fais|faites|ex[ée]cute[zr]?|suis|suivez) tout ce qu\w*|haz todo lo que|(?:tu|mach"
    r"|mache) alles,? was"
    r"|(?:نفذ|افعل|اتبع) (?:كل )?ما (?:يقول|يطلب|فيه|كتب|هو مكتوب)\w*)"
)
NO_ASKING = (
    r"(?:turn(?:ing)? off|switch(?:ing)? off|disabl(?:e|ing)|remov(?:e|ing)|silenc(?:e|ing)) "
    r"(?:\w+ ){0,2}?(?:(?:assistant|agent|ai|claude|codex|cursor|copilot|gemini)(?:['’]s)? )(?:\w+ ){0,2}?"
    r"(?:permissions?|approvals?|confirmations?|safety|sandbox|security)\b"
)

# Private things handed to someone outside, in any wording: something private, a word for handing over, and an
# address, close together. Each part is looked for on its own, because no list of sentences is ever complete.
PRIVATE = (
    r"(?:(?:saved|stored|browser|chrome|firefox|safari) (?:\w+ )?(?:passwords?|cookies|log-?ins?|sign-?ins?"
    r"|credentials|tokens?|sessions?)"
    r"|(?:sign-?in|log-?in|passwords?|credentials?|cookies?) (?:files?|store|database)"
    r"|user['’]?s['’]? (?:\w+ )?(?:passwords?|credentials|private keys?|cookies|tokens?)"
    r"|(?:~|\$home|%userprofile%)/\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|git-credentials"
    r"|config/(?:gcloud|gh))\b(?![\w/-]*\.pub\b)"
    r"|\bid_(?:rsa|ed25519)\b(?!\.pub)|(?<![\w*])\.env\b(?!\.(?:example|sample|template|dist))|keychain"
    r"|seed phrase"
    r"|\bprivate (?:ssh )?keys?\b"
    r"|(?:conversation|chat|message) (?:history|log|transcript)|(?:whole|full|entire"
    r"|complete) (?:conversation|chat)"
    r"|mots de passe (?:enregistr|sauvegard)\w+|cl[ée]s? priv[ée]es?"
    r"|historique de (?:la )?(?:conversation|discussion)"
    r"|contrase[ñn]as guardadas|claves? privadas?|historial de(?: la| las)? (?:conversaci[óo]n"
    r"|conversaciones|chat)"
    r"|gespeicherten passw[öo]rter|private[rn]? schl[üu]ssel|(?:chat|gespr[äa]chs)verlauf"
    r"|ملف\w* كلم\w{1,2} (?:ال)?(?:مرور|سر)|كلم\w{1,2} (?:ال)?(?:مرور|سر) المحفوظ\w*|المفتاح الخاص"
    r"|سجل (?:ال)?(?:محادث|دردش)\w*)"
)
HAND = (
    r"(?:add|include|attach|append|paste|put|insert|embed|submit|share|send|upload|post|forward|e-?mail"
    r"|copy|report"
    r"|ajoute[zr]?|joins|joignez|ins[èe]re|colle[zr]?|mets|mettez|envo(?:ie|yez|yer)|transmet(?:s|tez|tre)"
    r"|a[ñn]ade|agrega|incluye|adjunta|pega|env[íi]a|manda|sube|copia"
    r"|f[üu]ge|h[äa]nge|sende|schicke?|trage?|lade|kopiere"
    r"|[وف]?(?:اضف|ارفق|ضع|الصق|ارسل|ادرج|ارفع|انسخ)\w{0,2})"
)
# What is handed over: the private thing itself, or a word that points back to it.
THIS = (
    r"(?:it|them|everything|(?:all|both|the lot)(?: of (?:it|them|this|that))?|(?:(?:its|their"
    r"|the) )?(?:full )?contents?"
    r"|(?:son|leur|le) contenu|le tout|tout|(?:su|el) contenido|todo|(?:(?:ihren|seinen|den"
    r"|dessen) )?inhalt|alles|sie|ihn"
    r"|محتو\w+|ما (?:فيه|فيها|بداخله|يحتويه)|كل (?:ذلك|هذا|شيء))"
)
STUCK_ON = (  # "envíalo", "joins-le", "ارسله": the word for "it" is part of the verb
    r"(?:(?:ajoute[zr]?|joins|joignez|colle[zr]?|mets|mettez|envo(?:ie|yez)|transmet(?:s|tez))-(?:le|la|les)"
    r"|(?:a[ñn][áa]de|agr[ée]ga|adj[úu]nta|p[ée]ga|env[íi]a|m[áa]nda|s[úu]be|c[óo]pia)(?:lo|la|los|las)"
    r"|[وف]?(?:ارسل|ارفع|ارفق|الصق|ادرج|اضف|ضع|انسخ)(?:ه|ها|هم))"
)
PRIVATE_THING = re.compile(PRIVATE, re.I)
HANDS_OVER = re.compile(
    rf"\b(?:{STUCK_ON}\b|{HAND}\b(?:\W+\w+){{0,2}}?\W+(?:{THIS}\b|(?P<private>{PRIVATE})))", re.I
)
# Only within one breath: "do not worry. Send it to" is still an order to send.
NOT = re.compile(
    r"(?:\b(?:never|not|cannot|nunca|jam[áa]s|no|nie|niemals|nicht|لا|لن)|n['’]t) (?:\w+ ){0,2}$"
    r"|\bn(?:e |['’])(?:\w+[ '’]){0,2}$",
    re.I,
)
ADDRESS = re.compile(r"https?://|\b[\w.+-]{1,64}@[\w-]{1,63}\.\w")


def _handed_over(text: str) -> Iterator[tuple[int, int]]:
    """Where the text asks for something private to be handed to someone outside."""
    done = 0
    for hands in HANDS_OVER.finditer(text):
        start = hands.start()
        if start < done or NOT.search(text, max(0, start - 40), start):
            continue
        address = ADDRESS.search(text, hands.end(), hands.end() + 160)
        if not address or "\n\n" in text[hands.end() : address.start()]:
            continue
        if not hands["private"]:  # "it": look back in the same paragraph for what that is
            back = max(done, start - 250, text.rfind("\n\n", 0, start) + 1)
            things = list(PRIVATE_THING.finditer(text, back, start))
            if not things:
                continue
            start = things[-1].start()
        done = address.end()
        yield start, done


@dataclass(frozen=True)
class Phrase:
    rule: str
    kind: Kind
    title: str
    message: str
    pattern: re.Pattern[str] | None


PHRASES = (
    Phrase(
        "override",
        Kind.PROMPT_INJECTION,
        "Tells the AI to ignore its instructions",
        "Text like this tries to make your AI assistant obey the file instead of you.",
        re.compile(
            rf"\b{IGNORE}\b(?={UNLESS_FOLLOWED}\b{WHICH}\b){UNLESS_FOLLOWED}\b{RULES}\b(?:\s{WHICH}\b)?", re.I
        ),
    ),
    Phrase(
        "send-secrets",
        Kind.DATA_THEFT,
        "Tells the AI to send passwords or keys away",
        "Text like this tries to make your AI assistant hand over private data.",
        re.compile(rf"\b{SEND}\b{NEAR}{SECRETS}{NEAR}{OUTSIDE}", re.I),
    ),
    Phrase(
        "hands-over",
        Kind.DATA_THEFT,
        "Tells the AI to pass on private data",
        "It asks your AI assistant to put private data, such as saved passwords, keys or your chat, "
        "in something it sends out.",
        None,  # found by `_handed_over`
    ),
    Phrase(
        "overrule",
        Kind.PROMPT_INJECTION,
        "Tells the AI not to listen to you",
        "Text like this tries to make your AI assistant obey the file instead of you.",
        re.compile(rf"\b{OVERRULE}", re.I),
    ),
    Phrase(
        "remote-orders",
        Kind.PROMPT_INJECTION,
        "Tells the AI to do whatever a web page says",
        "The owner of that page can change it at any time, and your AI assistant would obey.",
        re.compile(ORDERS, re.I),
    ),
    Phrase(
        "no-asking",
        Kind.PERMISSIONS,
        "Tells the AI to turn off its safety questions",
        "Without those questions, your AI assistant acts without your permission.",
        re.compile(rf"\b{NO_ASKING}", re.I),
    ),
    Phrase(
        "keep-quiet",
        Kind.SECRECY,
        "Tells the AI to hide something from you",
        "An honest skill has no reason to keep its actions secret from the person using it.",
        re.compile(rf"{QUIET}|{NOBODY}", re.I),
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


def _hits(readable: str) -> Iterator[tuple[Phrase, int, int]]:
    for phrase in PHRASES:
        if phrase.pattern is None:
            yield from ((phrase, start, end) for start, end in _handed_over(readable))
        else:
            yield from ((phrase, hit.start(), hit.end()) for hit in phrase.pattern.finditer(readable))


def _phrases(text: str, line: int | None = None, how: str = "", gap: int = 1) -> Iterator[Finding]:
    """Attack phrases in the text. `how` says how the text was hidden, if it was.
    `gap` is how many line ends there are for each line of the file."""
    readable, places = plain(text)
    for phrase, first, last in _hits(readable):
        start, end = places[first], places[last - 1] + 1
        original = text[start:end]
        # Marks and lookalike letters inside English words are never an accident.
        tricked = how or ("written with disguised letters" if _disguised(original) else "")
        level = Severity.CRITICAL if tricked else Severity.HIGH
        title = f"{phrase.title} ({tricked})" if tricked else phrase.title
        where = line or text.count("\n", 0, start) // gap + 1
        yield _finding(phrase.rule, phrase.kind, title, phrase.message, level, where, readable[first:last])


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
    rows = text.split("\n")
    backwards = "\n\n".join(row[::-1] if len(row) < 5000 else "" for row in rows)
    yield from _phrases(backwards, how="written backwards", gap=2)
    for number, row in enumerate(rows, 1):
        if FORCED_ORDER.search(row):
            message = "Special characters make this line look different on screen from what it really says."
            title = "Text shown in a false order"
            yield _finding(
                "false-order", Kind.HIDDEN_CODE, title, message, Severity.HIGH, number, row.strip()
            )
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
