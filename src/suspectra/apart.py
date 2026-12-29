"""Run one of our own functions in a separate process, so that a time limit can stop it.

The other engines are programs of their own and can always be stopped. Our own checks read hostile text
too, and one slow search pattern would otherwise freeze the whole scan.
"""

import importlib
import json
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, get_args, get_type_hints

from pydantic import TypeAdapter

from suspectra.process import MAX_OUTPUT_BYTES, EngineFailure, run

ANSWER = "answer.jsonl"
# "-I" and the cleaned list of folders keep the user's current folder from adding code to this process.
START = (
    "import json, sys; job = json.load(sys.stdin); sys.path[:0] = job['folders'];"
    "from suspectra.apart import serve; serve(job)"
)


def _folders() -> list[str]:
    ours, here = str(Path(__file__).resolve().parent.parent), Path.cwd().resolve()
    others = [p for p in sys.path if p and Path(p).is_absolute() and Path(p).resolve() != here]
    return [ours, *(p for p in others if p != ours)]


def _types(function: Callable[..., Any]) -> tuple[list[TypeAdapter[Any]], TypeAdapter[Any]]:
    hints = get_type_hints(function)
    answer = hints.pop("return")
    if getattr(answer, "__origin__", None) is Iterator:
        (answer,) = get_args(answer)
    return [TypeAdapter(hint) for hint in hints.values()], TypeAdapter(answer)


def serve(job: dict[str, Any]) -> None:
    """The other side: runs in the separate process and writes down each answer as soon as it is ready."""
    function = getattr(importlib.import_module(job["module"]), job["name"])
    takes, gives = _types(function)
    answers = function(
        *(kind.validate_python(value) for kind, value in zip(takes, job["given"], strict=True))
    )
    written = 0
    with Path(ANSWER).open("wb") as out:
        for answer in answers if isinstance(answers, Iterator) else [answers]:
            line = gives.dump_json(answer) + b"\n"
            written += len(line)
            if written > MAX_OUTPUT_BYTES:
                sys.exit("found far too much")
            out.write(line)
            out.flush()


def each[T](function: Callable[..., Iterator[T]], seconds: float, *given: object) -> tuple[list[T], str]:
    """The answers that were ready in time, and why it stopped early, or an empty string."""
    return _ask(function, seconds, given)


def call[T](function: Callable[..., T], seconds: float, *given: object) -> T:
    answers, problem = _ask(function, seconds, given)
    if problem or not answers:
        raise EngineFailure(problem or "gave no answer")
    answer: T = answers[0]
    return answer


def _ask(function: Callable[..., Any], seconds: float, given: tuple[object, ...]) -> tuple[list[Any], str]:
    takes, gives = _types(function)
    job = {
        "folders": _folders(),
        "module": function.__module__,
        "name": function.__name__,
        "given": [kind.dump_python(value, mode="json") for kind, value in zip(takes, given, strict=True)],
    }
    problem = ""
    with tempfile.TemporaryDirectory(prefix="suspectra-apart-", ignore_cleanup_errors=True) as work:
        command = [sys.executable, "-I", "-X", "utf8", "-c", START]
        try:
            done = run(command, Path(work), seconds, stdin=json.dumps(job).encode())
            if done.code:
                lines = [line.strip() for line in done.err.splitlines() if line.strip()]
                problem = f"stopped with an error: {lines[-1] if lines else 'no explanation given'}"
        except EngineFailure as failure:
            problem = str(failure)
        file = Path(work) / ANSWER
        data = file.read_bytes() if file.is_file() else b""
    # The last piece is empty, or a line that was cut off when the process was stopped.
    return [gives.validate_json(line) for line in data.split(b"\n")[:-1]], problem
