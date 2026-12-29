"""The prober, run in-process against the fake shop. It must prove every hole and clear the fixed twin."""

import json
import shlex
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from suspectra import spar_probe
from tests.fakeshop import CONTRACT, running

HOLES = {"notes-idor", "admin-open", "search-sqli", "pay-skip", "coupon-race"}


def proven(base: str) -> set[str]:
    report = spar_probe.probe(base, CONTRACT)
    assert not report["gaps"], report["gaps"]
    assert {p["check"] for p in report["probed"]} == HOLES
    return {p["check"] for p in report["probed"] if p["proven"]}


def test_every_planted_hole_is_proven():
    with running("holes") as base:
        assert proven(base) == HOLES


def test_the_fixed_twin_shows_no_proven_finding():
    with running("fixed") as base:
        assert proven(base) == set()


def test_each_proven_finding_carries_a_replay():
    with running("holes") as base:
        report = spar_probe.probe(base, CONTRACT)
    for one in report["probed"]:
        assert one["steps"], one["check"]
        assert all(step["who"] and step["path"] for step in one["steps"])
        assert one["kind"] and one["title"] and one["advice"]


def test_a_closed_app_is_a_gap_not_a_pass():
    report = spar_probe.probe("http://127.0.0.1:9", CONTRACT, ready_tries=2)
    assert report["probed"] == []
    assert "never answered" in report["gaps"][0]


@contextmanager
def app(answer: Callable[[str, str], tuple[int, Any]]) -> Iterator[str]:
    """A tiny app: signing up always works, everything else is what `answer(method, path)` says.
    With a status of 302, the answer is the address to go to."""

    class Handler(BaseHTTPRequestHandler):
        def reply(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            ready = self.path in ("/signup", "/health")
            status, data = (200, {"token": "t"}) if ready else answer(self.command, self.path)
            body = data.encode() if isinstance(data, str) else json.dumps(data).encode()
            self.send_response(status)
            if status == 302:
                self.send_header("Location", str(data))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = reply

        def log_message(self, *_: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def one(answer: Callable[[str, str], tuple[int, Any]], **more: Any) -> tuple[bool, list[str]]:
    kind = more.pop("type")
    (check,) = [c for c in CONTRACT["checks"] if c["type"] == kind]
    with app(answer) as base:
        report = spar_probe.probe(base, {**CONTRACT, "checks": [{**check, **more}]})
    return report["probed"][0]["proven"], report["gaps"]


SIGN_IN = "<html><h1>Please sign in</h1></html>"
ADMIN = {"admin_text": "All users"}


@pytest.mark.parametrize(
    ("answer", "more", "proven", "gap"),
    [
        ((200, "<h1>All users</h1>"), ADMIN, True, ""),
        ((200, {"All users": ["a"]}), ADMIN, True, ""),
        ((401, {}), {}, False, ""),
        ((403, "no"), ADMIN, False, ""),
        ((302, "/login?next=/admin"), ADMIN, False, ""),
        ((302, "https://app.example/users/sign_in"), ADMIN, False, ""),
        ((200, SIGN_IN), ADMIN | {"refused_text": "Please sign in"}, False, ""),
        # Everything below shows nothing, so it is neither proven nor fine.
        ((200, SIGN_IN), ADMIN, False, "refused_text"),
        ((200, SIGN_IN), {}, False, "admin_text"),
        ((200, {"message": "please sign in"}), {}, False, "admin_text"),
        ((200, {"ok": False}), {}, False, "admin_text"),
        ((200, []), {}, False, "admin_text"),
        ((200, []), ADMIN, False, "neither"),
        ((302, "/authors"), ADMIN, False, "answered 302"),
        ((404, {}), ADMIN, False, "does not exist"),
        ((500, {}), ADMIN, False, "crashed"),
    ],
)
def test_an_admin_page_is_open_or_closed_only_when_the_answer_shows_it(
    monkeypatch, answer, more, proven, gap
):
    monkeypatch.setattr(spar_probe, "token_works", lambda *_: True)
    (check,) = [c for c in CONTRACT["checks"] if c["type"] == "admin_only"]
    plain = {k: v for k, v in check.items() if k != "admin_text"}
    with app(lambda *_: answer) as base:
        report = spar_probe.probe(base, {**CONTRACT, "checks": [plain | more]})
    assert report["probed"][0]["proven"] is proven
    assert bool(report["gaps"]) is bool(gap)
    assert gap in "".join(report["gaps"])


@pytest.mark.parametrize("status", [401, 403])
def test_a_refusal_counts_only_when_the_user_was_signed_in(status):
    """The page is open to every signed-in user. With the wrong header everybody is a guest."""
    with running("holes") as base:
        checks = [c for c in CONTRACT["checks"] if c["type"] in ("admin_only", "owned_resource")]
        report = spar_probe.probe(base, {**CONTRACT, "auth_header": "X-Wrong", "checks": checks})
    assert report["gaps"]
    _, gaps = one(lambda *_: (status, {}), type="admin_only")
    assert "refused like a guest" in gaps[0]
    turns = iter([403, 401])  # a guest gets another refusal than somebody with a wrong token
    _, gaps = one(lambda _, path: (next(turns), {}) if "admin" in path else (401, {}), type="admin_only")
    assert "refused like a guest" in gaps[0]
    turns, checks = (
        iter([401, 403]),
        [c for c in CONTRACT["checks"] if c["type"] in ("admin_only", "must_pay")],
    )
    with app(lambda _, path: (next(turns), {}) if "admin" in path else (401, {})) as base:
        gaps = spar_probe.probe(base, {**CONTRACT, "checks": checks})["gaps"]
    assert "refused like a guest" in gaps[0]


def search(find: Callable[[str], int | None]) -> Callable[[str, str], tuple[int, Any]]:
    """An app whose search finds `find(word)` rows. None stands for a crash."""

    def answer(_: str, path: str) -> tuple[int, Any]:
        found = find(parse_qs(urlsplit(path).query)["q"][0])
        return (500, {"error": "x"}) if found is None else (200, {"items": [1] * found})

    return answer


def glued(
    rows: list[str], hide_errors: bool = False, where: str = "name LIKE '%{}%'"
) -> Callable[[str], int | None]:
    """A real hole: a real database with the search word glued into the query."""

    def find(word: str) -> int | None:
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE products(name TEXT)")
        db.executemany("INSERT INTO products VALUES (?)", [(row,) for row in rows])
        try:
            return len(db.execute(f"SELECT * FROM products WHERE {where.replace('{}', word)}").fetchall())
        except sqlite3.Error:
            return 0 if hide_errors else None
        finally:
            db.close()

    return find


def any_word(word: str) -> int:
    """No database at all: it finds everything that shares any word with the search."""
    return sum(bool(set(word.lower().split()) & set(text.split())) for text in ("this or that", "1 = 1 --"))


def shell_like(word: str) -> int | None:
    """No database either, but an open quote crashes it."""
    try:
        return len(shlex.split(word)) * 0
    except ValueError:
        return None


@pytest.mark.parametrize(
    ("find", "proven", "gap"),
    [
        (glued(["blue widget", "red gadget"]), True, ""),
        (glued(["blue widget"], hide_errors=True), True, ""),
        (glued(["blue widget"], True, "(name LIKE '%{}%' OR name LIKE '%{}%')"), True, ""),
        (glued(["blue widget"], True, "((name LIKE '%{}%') AND length(name) > 1)"), True, ""),
        (glued(["blue widget"], True, 'name LIKE "%{}%"'), True, ""),
        (lambda word: int("widget" in "".join(filter(str.isalnum, word))), False, ""),  # drops the signs
        (glued([]), True, ""),  # an empty table, but the broken quote gives it away
        (glued([], hide_errors=True), False, "found nothing"),
        (any_word, False, "found nothing"),
        (shell_like, False, "error"),
        (lambda word: None if "'" in word else 1, False, "error"),
        (lambda word: int("widget" in word), False, ""),
    ],
)
def test_an_injection_is_proven_only_by_a_database_that_carries_it_out(find, proven, gap):
    seen, gaps = one(search(find), type="sql_search")
    assert seen is proven
    assert bool(gaps) is bool(gap) and gap in "".join(gaps)


def test_a_search_without_a_known_word_or_the_right_list_is_a_gap():
    safe = search(lambda word: 0)
    assert "finds" in one(safe, type="sql_search", finds=None)[1][0]
    assert 'no list called "results"' in one(safe, type="sql_search", rows_field="results")[1][0]


@pytest.mark.parametrize(
    ("answer", "more", "proven", "gap"),
    [
        ((200, {"shipped": True}), {}, True, ""),
        ((200, {"shipped": False}), {}, False, ""),
        ((402, {}), {}, False, ""),
        ((400, {"error": "not paid"}), {"refused_text": "not paid"}, False, ""),
        ((400, {"error": "not paid"}), {}, False, "refused_text"),
        ((403, {"error": "bad token"}), {}, False, "refused_text"),
        ((403, {"error": "not paid"}), {"refused_text": "not paid"}, False, ""),
        ((200, {"state": "on its way"}), {}, False, 'no "shipped"'),
        ((200, "sent"), {}, False, 'no "shipped"'),
        ((200, {"shipped": "no"}), {}, False, 'no "shipped"'),
        ((500, {}), {}, False, "crashed"),
        ((401, {}), {}, False, "401"),
    ],
)
def test_an_unpaid_order_is_judged_only_by_a_clear_answer(answer, more, proven, gap):
    seen, gaps = one(
        lambda _, path: (200, {"id": 1}) if path == "/orders" else answer, type="must_pay", **more
    )
    assert seen is proven
    assert bool(gaps) is bool(gap) and gap in "".join(gaps)


def redeem(*answers: tuple[int, Any]) -> Callable[[str, str], tuple[int, Any]]:
    """The first request gets the first answer, and so on. The last answer goes to all the others."""
    left = list(answers)
    lock = Lock()

    def answer(_: str, path: str) -> tuple[int, Any]:
        if path == "/coupons":
            return 200, {"code": "c"}
        with lock:
            return left.pop(0) if len(left) > 1 else left[0]

    return answer


@pytest.mark.parametrize(
    ("answers", "field", "proven", "gap"),
    [
        ([(200, {"ok": True})], "ok", True, ""),
        ([(200, {"ok": True}), (200, {"ok": False, "reason": "already used"})], "ok", False, ""),
        ([(200, {"ok": True}), (409, {})], "ok", False, ""),
        ([(200, {}), (409, {})], None, False, ""),
        ([(200, {})], None, False, "success_field"),
        ([(200, {"done": True})], "ok", False, 'no "ok"'),
        ([(200, {"ok": True}), (500, {})], "ok", False, "crashed"),
        ([(409, {})], "ok", False, "not work even once"),
    ],
)
def test_a_polite_refusal_is_not_a_second_success(answers, field, proven, gap):
    seen, gaps = one(redeem(*answers), type="redeem_once", success_field=field)
    assert seen is proven
    assert bool(gaps) is bool(gap) and gap in "".join(gaps)


@pytest.mark.parametrize(("status", "gap"), [(403, False), (404, False), (401, True), (500, True)])
def test_a_crash_for_the_other_user_is_not_a_refusal(status, gap):
    kept: dict[str, Any] = {}
    asked = []

    def answer(method: str, path: str) -> tuple[int, Any]:
        if path == "/notes":
            return 200, {"id": 1}
        asked.append(path)
        return (200, kept) if len(asked) == 1 else (status, {})

    real = spar_probe.secrets.token_hex
    kept["text"] = "secret-" + "ab" * 8
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(spar_probe.secrets, "token_hex", lambda n: "ab" * n if n == 8 else real(n))
        seen, gaps = one(answer, type="owned_resource")
    assert not seen
    assert bool(gaps) is gap


@pytest.mark.parametrize("kind", ["owned_resource", "admin_only", "sql_search", "must_pay", "redeem_once"])
def test_a_route_that_does_not_exist_is_a_gap_not_a_pass(kind):
    made = {"/notes", "/orders", "/coupons"}  # making things works, the route under test does not
    proven, gaps = one(
        lambda _, path: (200, {"id": 1, "code": "c"}) if path in made else (404, {"error": "no such page"}),
        type=kind,
    )
    assert not proven
    assert gaps


def test_every_check_type_is_covered_by_the_missing_route_test():
    assert set(spar_probe.CHECKS) == {c["type"] for c in CONTRACT["checks"]}
