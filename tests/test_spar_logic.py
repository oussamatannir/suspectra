"""The prober, run in-process against the fake shop. It must prove every hole and clear the fixed twin."""

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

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
    """A tiny app: signing up always works, everything else is what `answer(method, path)` says."""

    class Handler(BaseHTTPRequestHandler):
        def reply(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            status, data = (
                (200, {"token": "t"}) if self.path == "/signup" else answer(self.command, self.path)
            )
            body = data.encode() if isinstance(data, str) else json.dumps(data).encode()
            self.send_response(status)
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


def test_a_sign_in_page_is_not_an_open_admin_page():
    proven, gaps = one(lambda *_: (200, SIGN_IN), type="admin_only")
    assert not proven
    assert "admin_text" in gaps[0]  # a page alone does not tell, so it is not called fine either
    assert one(lambda *_: (200, SIGN_IN), type="admin_only", admin_text="All users") == (False, [])
    assert one(lambda *_: (200, "<h1>All users</h1>"), type="admin_only", admin_text="All users") == (
        True,
        [],
    )
    assert one(lambda *_: (200, {"error": "admins only"}), type="admin_only") == (False, [])


def search(replies: dict[str, int]) -> Callable[[str, str], tuple[int, Any]]:
    """An app that answers by what is in the search word: the injection, a doubled quote, or a plain word."""

    def answer(_: str, path: str) -> tuple[int, Any]:
        kind = "injection" if "OR" in path else "doubled" if "%27%27" in path else "plain"
        return replies[kind], {"items": []}

    return answer


def test_a_server_error_alone_is_not_an_injection():
    assert one(search({"plain": 200, "doubled": 200, "injection": 500}), type="sql_search") == (True, [])
    proven, gaps = one(search({"plain": 200, "doubled": 500, "injection": 500}), type="sql_search")
    assert not proven
    assert "error" in gaps[0]


@pytest.mark.parametrize("kind", ["owned_resource", "sql_search", "must_pay", "redeem_once"])
def test_a_route_that_does_not_exist_is_a_gap_not_a_pass(kind):
    made = {"/notes", "/orders", "/coupons"}  # making things works, the route under test does not
    proven, gaps = one(
        lambda _, path: (200, {"id": 1, "code": "c"}) if path in made else (404, {"error": "no such page"}),
        type=kind,
    )
    assert not proven
    assert gaps
