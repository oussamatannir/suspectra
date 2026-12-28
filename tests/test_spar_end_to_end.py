"""The whole sparring pipeline in real Docker: build the practice shop, start it, probe it, tear it down.

Slow; run with: pytest -m spar. The shop image is built with no network, so it must stay dependency-free.
"""

import json
import shutil
from pathlib import Path

import pytest

from suspectra import docker, spar
from suspectra.findings import Proof, Status

pytestmark = pytest.mark.spar

SHOP = Path(__file__).parent / "shop"


@pytest.fixture(scope="module", autouse=True)
def node_base() -> None:
    """The shop's Dockerfile says FROM node:24-slim; point that at whatever node image is loaded here."""
    if docker.image_id("node:24-slim"):
        return
    loaded = docker.call(["image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "node"]).out.decode().split()
    if not loaded:
        pytest.skip("no node image is loaded; run: docker pull node:24-slim")
    docker.call(["image", "tag", loaded[0], "node:24-slim"])


def twin(tmp_path: Path, mode: str) -> Path:
    folder = tmp_path / mode
    shutil.copytree(SHOP, folder)
    contract = json.loads((folder / "suspectra.json").read_text("utf-8"))
    contract["env"]["MODE"] = mode
    (folder / "suspectra.json").write_text(json.dumps(contract), "utf-8")
    return folder


def test_every_planted_hole_is_proven_with_a_replay(tmp_path: Path) -> None:
    report = spar.spar(twin(tmp_path, "holes"))
    assert report.engines[0].status is Status.CHECKED, report.engines[0].reasons
    proven = {f.subject for f in report.findings if f.proof is Proof.PROVEN}
    assert proven == {"notes-idor", "admin-open", "search-sqli", "pay-skip", "coupon-race"}
    assert all(f.steps for f in report.findings)  # every finding carries its requests, as a replay


def test_the_fixed_twin_gives_no_proven_finding(tmp_path: Path) -> None:
    report = spar.spar(twin(tmp_path, "fixed"))
    assert report.engines[0].status is Status.CHECKED, report.engines[0].reasons
    assert [f for f in report.findings if f.proof is Proof.PROVEN] == []
    assert report.complete  # a clean run is only "clean" when everything was actually checked
