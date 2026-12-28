"""The whole sparring pipeline in real Docker: build the practice shop, start it, probe it, tear it down.

Slow; run with: pytest -m spar. The shop image is built with no network, so it must stay dependency-free.
"""

import json
import secrets
import shutil
import socket
from pathlib import Path

import pytest

from suspectra import docker, spar
from suspectra.findings import Proof, Status

pytestmark = pytest.mark.spar

SHOP = Path(__file__).parent / "shop"


def need_node() -> None:
    """The shop's Dockerfile says FROM node:24-slim; point that at whatever node image is loaded here."""
    if docker.image_id("node:24-slim"):
        return
    loaded = docker.call(["image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "node"]).out.decode().split()
    if not loaded:
        pytest.skip("no node image is loaded; run: docker pull node:24-slim")
    docker.call(["image", "tag", loaded[0], "node:24-slim"])


@pytest.fixture(scope="module", autouse=True)
def node_base() -> None:
    need_node()


def twin(tmp_path: Path, mode: str) -> Path:
    folder = tmp_path / mode
    shutil.copytree(SHOP, folder)
    contract = json.loads((folder / "suspectra.json").read_text("utf-8"))
    contract["env"]["MODE"] = mode
    (folder / "suspectra.json").write_text(json.dumps(contract), "utf-8")
    return folder


TRY_TO_LEAVE = """
import json, socket, sys
me = [line.split()[0] for line in open("/etc/hosts") if line.strip()][-1]
first = me.rsplit(".", 1)[0] + ".1"  # where Docker normally puts this computer
def reach(host, port):
    try:
        socket.create_connection((host, port), 2).close()
        return True
    except OSError:
        return False
hosts = ["1.1.1.1", "host.docker.internal", "192.168.65.254", *([first] if first != me else [])]
routes = [line.split()[1] for line in open("/proc/net/route").read().splitlines()[1:]]
print(json.dumps({
    "reached": [[h, p] for h in hosts for p in (int(sys.argv[1]), 111, 443) if reach(h, p)],
    "way_out": "00000000" in routes,
}))
"""


def test_nothing_in_the_sparring_network_can_reach_the_internet_or_this_computer() -> None:
    net = f"spar-net-{secrets.token_hex(8)}"
    with socket.socket() as here:
        here.bind(("0.0.0.0", 0))  # a service on this computer, which must stay out of reach
        here.listen()
        here.settimeout(0.5)
        try:
            spar.open_network(net)
            command = ["run", "--rm", f"--network={net}", "--entrypoint=python3", docker.image(), "-c"]
            done = docker.call([*command, TRY_TO_LEAVE, str(here.getsockname()[1])], 60)
        finally:
            docker.call(["network", "rm", "--force", net], 60)
        assert json.loads(done.out) == {"reached": [], "way_out": False}, done.err
        with pytest.raises(TimeoutError):
            here.accept()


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
