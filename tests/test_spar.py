"""Sparring's orchestration, without real containers: contract checks and the safety of the commands."""

import itertools
import json

import pytest

from suspectra import spar
from suspectra.findings import Proof, Status
from suspectra.process import Done, EngineFailure
from suspectra.snapshot import IntakeError
from tests.fakeshop import CONTRACT

_count = itertools.count()


def app_folder(tmp_path, contract=CONTRACT, dockerfile="FROM scratch\n"):
    folder = tmp_path / f"app{next(_count)}"
    folder.mkdir()
    (folder / "suspectra.json").write_text(json.dumps(contract), "utf-8")
    if dockerfile is not None:
        (folder / "Dockerfile").write_text(dockerfile, "utf-8")
    return folder


def _bare(tmp_path):
    """A folder with a Dockerfile but no contract, to check the contract is required."""
    folder = tmp_path / f"bare{next(_count)}"
    folder.mkdir()
    (folder / "Dockerfile").write_text("FROM scratch", "utf-8")
    return folder


def test_the_contract_is_required_and_must_use_paths_not_addresses(tmp_path):
    with pytest.raises(IntakeError, match="does not exist"):
        spar.read_contract(tmp_path / "nope")
    with pytest.raises(IntakeError, match="suspectra"):
        spar.read_contract(_bare(tmp_path))
    with pytest.raises(IntakeError, match="Dockerfile"):
        spar.read_contract(app_folder(tmp_path, dockerfile=None))
    bad = {
        **CONTRACT,
        "checks": [
            {"id": "x", "type": "admin_only", "request": {"method": "GET", "path": "http://elsewhere/x"}}
        ],
    }
    with pytest.raises(IntakeError, match="addresses"):
        spar.read_contract(app_folder(tmp_path, bad))
    for place in ("health", "signup"):
        value = (
            "@elsewhere.example/" if place == "health" else {"method": "POST", "path": "@elsewhere.example"}
        )
        with pytest.raises(IntakeError, match="addresses"):
            spar.read_contract(app_folder(tmp_path, {**CONTRACT, place: value}))
    for broken in ({"checks": "x"}, {"checks": ["x"]}, {"checks": []}, {"signup": None}):
        with pytest.raises(IntakeError, match=r"suspectra\.json"):
            spar.read_contract(app_folder(tmp_path, {**CONTRACT, **broken}))
    worse = {
        **CONTRACT,
        "checks": [{"id": "x", "type": "nonsense", "request": {"method": "GET", "path": "/x"}}],
    }
    with pytest.raises(IntakeError, match="Unknown check type"):
        spar.read_contract(app_folder(tmp_path, worse))


CLOSED = b'[{"Subnet":"172.19.0.0/16"}]'  # what Docker 29 answers for an isolated network


def test_the_network_is_internal_and_no_port_is_ever_published():
    assert "--internal" in spar.network_args("n")
    assert "com.docker.network.bridge.gateway_mode_ipv4=isolated" in spar.network_args("n")
    app = spar.app_args("n", "app", "img", {"PORT": "3000"})
    db = spar.db_args("n", "db", "pg", "pw")
    prober = spar.prober_args("n", "http://app:3000", "box", CONTRACT)
    for args in (app, db, prober):
        assert "--network=n" in args
        assert not any(a in ("-p", "--publish") or a.startswith(("-p", "--publish")) for a in args)
    assert "--network-alias=app" in app


def test_everything_started_is_torn_down_even_when_the_prober_fails(tmp_path, monkeypatch):
    calls = []

    def fake(args, timeout=30, stdin=b""):
        calls.append(list(args))
        if args[:2] == ["network", "inspect"]:
            return Done(0, CLOSED, "")
        if args[0] == "build":
            return Done(0, b"sha256:app\n", "")
        if args[:2] == ["run", "--detach"]:
            return Done(0, b"id\n", "")
        if "--entrypoint=python" in args:
            return Done(1, b"", "boom")  # the prober fails
        return Done(0, b"", "")

    monkeypatch.setattr(spar.docker, "call", fake)
    with pytest.raises(EngineFailure):
        spar.run_sparring(app_folder(tmp_path), CONTRACT, "box")
    verbs = [(c[0], c[1] if len(c) > 1 else "") for c in calls]
    assert ("network", "create") in verbs
    # Both containers and the built image are removed, and the network last.
    removed = [c for c in calls if c[0] in ("rm", "image", "network") and ("--force" in c)]
    assert any(c[0] == "rm" for c in removed)  # containers
    assert any(c[:2] == ["image", "rm"] for c in removed)  # the app image we built
    assert calls[-1][:2] == ["network", "rm"]


@pytest.mark.parametrize(
    "answers",
    [
        {"create": Done(1, b"", "unknown gateway mode isolated")},  # Docker 27 refuses the setting
        {
            "inspect": Done(0, b'[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]', "")
        },  # an older one ignores it: this computer is reachable
        {"inspect": Done(1, b"", "gone")},  # we could not find out
        {"inspect": Done(0, b"null", "")},
        {"inspect": Done(0, b"not json", "")},
    ],
)
def test_nothing_is_started_when_the_network_is_not_cut_off_from_this_computer(
    tmp_path, monkeypatch, answers
):
    calls = []

    def fake(args, timeout=30, stdin=b""):
        calls.append(list(args))
        return answers.get(args[1], Done(0, CLOSED, ""))

    monkeypatch.setattr(spar.docker, "call", fake)
    with pytest.raises(EngineFailure, match="Docker 28"):
        spar.run_sparring(app_folder(tmp_path), CONTRACT, "box")
    assert not [c for c in calls if c[0] in ("run", "build")]
    assert calls[-1][:2] == ["network", "rm"]


def test_no_docker_is_not_checked_never_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(spar.docker, "running", lambda: False)
    report = spar.spar(app_folder(tmp_path))
    assert report.engines[0].status is Status.NOT_CHECKED
    assert not report.complete
    assert "Docker" in report.engines[0].reasons[0]


def test_proven_probes_become_proven_findings_with_a_replay(tmp_path, monkeypatch):
    answer = {
        "probed": [
            {
                "check": "notes-idor",
                "proven": True,
                "kind": "broken-access-control",
                "severity": "high",
                "title": "One user can read another user's data",
                "detail": "d",
                "advice": "a",
                "steps": [
                    {
                        "who": "user B",
                        "method": "GET",
                        "path": "/notes/1",
                        "status": 200,
                        "note": "got the secret",
                    }
                ],
            },
            {"check": "pay-skip", "proven": False, "gap": "could not place the order"},
        ],
        "gaps": [],
    }
    monkeypatch.setattr(spar.docker, "running", lambda: True)
    monkeypatch.setattr(spar.docker, "image", lambda: "box")
    monkeypatch.setattr(
        spar, "run_sparring", lambda folder, contract, image: spar.ProbeReport.model_validate(answer)
    )
    report = spar.spar(app_folder(tmp_path))
    assert report.engines[0].status is Status.PARTLY  # the unproven check left a gap
    assert [f.proof for f in report.findings] == [Proof.PROVEN]
    one = report.findings[0]
    assert one.subject == "notes-idor"
    assert one.steps and "user B: GET /notes/1 → 200" in one.steps[0]
    assert "pay-skip" in " ".join(report.engines[0].reasons)
