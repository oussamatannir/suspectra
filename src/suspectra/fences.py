"""Find the blocks of code in a Markdown text, line by line, so a hostile text cannot make it slow."""

import re
from collections.abc import Iterator
from dataclasses import dataclass

ROW = re.compile(r"[^\n]*\n|[^\n]+")
# A block may also start right behind the sign of a list: "1. ```sh".
OPENS = re.compile(r"((?:[ \t]*(?:[-*+]|\d{1,9}[.)])[ \t]+)*[ \t]*)(`{3,}|~{3,})([^\n]*)")


@dataclass(frozen=True)
class Fence:
    start: int
    end: int
    indent: str
    language: str
    body: str
    closed: bool


def _opening(row: str) -> re.Match[str] | None:
    found = OPENS.match(row)
    # Three quotes around words in one line are not the start of a block.
    return None if found and found[2][0] == "`" and "`" in found[3] else found


def fences(text: str) -> Iterator[Fence]:
    """A block that is never closed ends where the next one starts. If it went on to the end of the text, one
    lonely line of ~~~ would hide everything below it, and an assistant still reads that."""
    rows = [(row.start(), row.end(), row.group()) for row in ROW.finditer(text)]
    # For each row: the longest closing line that is still to come, so that nothing is searched for twice.
    ahead, longest = [{"`": 0, "~": 0}] * len(rows), {"`": 0, "~": 0}
    for number in range(len(rows) - 1, -1, -1):
        ahead[number] = longest
        words = rows[number][2].strip()
        if len(words) >= 3 and words[0] in longest and not words.strip(words[0]):
            longest = {**longest, words[0]: max(longest[words[0]], len(words))}
    number = 0
    while number < len(rows):
        start, inside, row = rows[number]
        found = _opening(row)
        last, number = number, number + 1
        if not found:
            continue
        mark, closed = found[2], ahead[last][found[2][0]] >= len(found[2])
        while number < len(rows):
            words = rows[number][2].strip()
            if len(words) >= len(mark) and not words.strip(mark[0]) if closed else _opening(rows[number][2]):
                break
            number += 1
        ends, after = rows[number][:2] if number < len(rows) else (len(text), len(text))
        language = re.match(r"\w*", found[3].strip().lstrip("{. "))
        body = text[inside:ends]
        yield Fence(start, after if closed else ends, found[1], language[0] if language else "", body, closed)
        number += closed
