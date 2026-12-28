"""The prober, run in-process against the fake shop. It must prove every hole and clear the fixed twin."""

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
