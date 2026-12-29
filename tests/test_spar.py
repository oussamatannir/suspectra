"""Sparring's orchestration, without real containers: contract checks and the safety of the commands."""

import itertools
import json

import pytest
from typer.testing import CliRunner

from suspectra import cli, spar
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
    prober = spar.prober_args("n", "probe", "http://app:3000", "box", CONTRACT)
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
    # The prober goes first, then the app and the built image, and the network last. Nothing stays behind.
    names = {c[-1].split("-")[1] for c in calls if c[0] == "rm"}
    assert names == {"prober", "db", "app"}
    assert next(c for c in calls if c[0] == "rm")[-1].startswith("spar-prober-")
    assert all("--volumes" in c for c in calls if c[0] == "rm")
    removed = [c for c in calls if c[0] in ("rm", "image", "network") and ("--force" in c)]
    assert any(c[0] == "rm" for c in removed)  # containers
    assert any(c[:2] == ["image", "rm"] for c in removed)  # the app image we built
    assert calls[-1][:2] == ["network", "rm"]


def test_everything_else_is_still_removed_when_one_step_takes_too_long(tmp_path, monkeypatch):
    calls = []

    def fake(args, timeout=30, stdin=b""):
        calls.append(list(args))
        if args[0] == "rm" or "--entrypoint=python" in args:
            raise EngineFailure("took longer than 60 seconds and was stopped")
        return Done(0, CLOSED if args[:2] == ["network", "inspect"] else b"", "")

    monkeypatch.setattr(spar.docker, "call", fake)
    with pytest.raises(EngineFailure):
        spar.run_sparring(app_folder(tmp_path), CONTRACT, "box")
    assert sum(c[0] == "rm" for c in calls) == 3
    assert calls[-1][:2] == ["network", "rm"]


FROM = "FROM node:24-slim\n"


@pytest.mark.parametrize(
    "dockerfile",
    [
        FROM + "ADD http://host.docker.internal:18765/x /x",
        FROM + "add --chown=node https://a.example/x /x",
        FROM + "ARG U=http://a.example\nADD $U /x",
        FROM + "ONBUILD  ADD http://a.example/x /x",
        FROM + "AD\\\nD http://a.example/x /x",
        FROM + "ONBUILD \\  \n# a comment\n\nADD http://a.example/x /x",
        FROM + "# a comment \\\nA\\\nDD http://a.example/x /x",
        FROM + "ENV A=b\\\\\nA\\\nDD http://a.example/x /x",
        FROM + "onb\\ \nuild ADD http://a.example/x /x",
        FROM + "ONBUILD ad\\\nd http://a.example/x /x",
        "# syntax=evil.example/frontend\n" + FROM,
        "#!/x\n# Syntax = docker.io/evil/dockerfile:1\n" + FROM,
        "// syntax=evil/frontend\n" + FROM,
        '{"syntax": "evil/frontend"}',
        "\ufeff# syntax=docker/dockerfile-evil\n" + FROM,
        "# escape=`\n" + FROM + "AD`\nD http://a.example/x /x",
    ],
)
def test_a_build_that_would_fetch_from_outside_is_refused(tmp_path, dockerfile):
    with pytest.raises(IntakeError, match="Dockerfile"):
        spar.read_contract(app_folder(tmp_path, dockerfile=dockerfile))


@pytest.mark.parametrize(
    "dockerfile",
    [
        "# syntax=docker/dockerfile:1.7\n" + FROM + "COPY . /app\nRUN echo ADD \\\n  && true",
        FROM + "RUN apt-get update && \\\nadd-apt-repository x",
        "# An address: http://a.example\r\n" + FROM.replace("\n", "\r\n") + "COPY add.js ./\r\n",
    ],
)
def test_an_ordinary_dockerfile_is_accepted(tmp_path, dockerfile):
    assert spar.read_contract(app_folder(tmp_path, dockerfile=dockerfile))["port"] == 3000


@pytest.mark.parametrize(
    "change",
    [
        {"port": "abc"},
        {"port": 0},
        {"port": 70000},
        {"env": {"A": 1}},
        {"env": ["A"]},
        {"env": {"A=B": "1"}},
        {"image": "--privileged"},
        {"db_image": "a b"},
        {"database": "mysql"},
        {"auth_header": "X: y\r\nZ"},
        {"signup": {"method": "TRACE", "path": "/signup"}},
        {"chekcs": []},
        {"checks": [{"id": "x", "type": "admin_only"}]},
        {"checks": [{"id": "x", "type": "admin_only", "request": {"path": "/a"}, "admin_txt": "All"}]},
        {"checks": [{"id": 1, "type": "admin_only", "request": {"path": "/a"}}]},
        {"checks": [CONTRACT["checks"][4] | {"times": 100_000}]},
    ],
)
def test_a_bad_value_is_wrong_use_and_never_looks_like_a_result(tmp_path, change):
    folder = app_folder(tmp_path, {**CONTRACT, **change})
    done = CliRunner().invoke(cli.app, ["spar", str(folder)])
    assert done.exit_code == 2, done.output
    assert "suspectra.json" in " ".join(done.output.split())


def test_a_named_image_is_never_downloaded():
    assert "--pull=never" in spar.app_args("n", "a", "someone/app", {})
    assert "--pull=never" in spar.db_args("n", "d", "someone/db", "pw")
    assert "--pull=never" not in spar.db_args("n", "d", spar.DEFAULT_DB_IMAGE, "pw")


def test_a_crash_never_looks_like_a_result(monkeypatch, capsys):
    def crash():
        raise RuntimeError("oops \x1b[2J")

    monkeypatch.setattr(cli, "app", crash)
    monkeypatch.delenv("SUSPECTRA_DEBUG", raising=False)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 3
    told = capsys.readouterr().err
    assert "nothing was decided" in told and "\x1b" not in told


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
