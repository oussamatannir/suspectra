"""Find the blocks of code in a Markdown text, line by line, so a hostile text cannot make it slow."""

import re
from collections.abc import Iterator
from dataclasses import dataclass

ROW = re.compile(r"[^\n]*\n|[^\n]+")
OPENS = re.compile(r"([ \t]*)(`{3,}|~{3,})([^\n]*)")


@dataclass(frozen=True)
class Fence:
    start: int
    end: int
    indent: str
    language: str
    body: str
    closed: bool  # without an end, the block goes on to the end of the text


def fences(text: str) -> Iterator[Fence]:
    opened, mark, inside = None, "", 0
    for row in ROW.finditer(text):
        if opened is None:
            found = OPENS.match(row.group())
            # Three quotes around words in one line are not the start of a block.
            if found and not (found[2][0] == "`" and "`" in found[3]):
                opened, mark, inside = (row.start(), found[1], found[3]), found[2], row.end()
            continue
        words = row.group().strip()
        if len(words) >= len(mark) and not words.strip(mark[0]):
            yield _fence(text, opened, inside, row.start(), row.end(), closed=True)
            opened = None
    if opened is not None:
        yield _fence(text, opened, inside, len(text), len(text), closed=False)


def _fence(
    text: str, opened: tuple[int, str, str], inside: int, last: int, end: int, *, closed: bool
) -> Fence:
    start, indent, info = opened
    language = re.match(r"\w*", info.strip())
    return Fence(start, end, indent, language[0] if language else "", text[inside:last], closed)
