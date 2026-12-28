"""Sparring: start a private copy of the user's own app and exercise it as fake users.

Everything runs inside Docker on an internal network: the app, a throwaway database, and the prober.
An isolated internal network has no way out to the internet or to this computer, and no port is published,
so the prober can reach only the app Suspectra started here. No other address is possible,
so there is nothing to allow and no way to point it at anything else.

The app folder must hold a `suspectra.json` contract (which routes to exercise) and a Dockerfile.
Only paths are allowed in the contract, never whole addresses, so sparring cannot be aimed elsewhere.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from suspectra import __version__, docker
from suspectra.engines.base import last_line
from suspectra.findings import (
    EngineResult,
    Finding,
    Kind,
    Proof,
    Report,
    Severity,
    Source,
    Status,
)
from suspectra.process import Done, EngineFailure
from suspectra.snapshot import IntakeError
from suspectra.spar_probe import CHECKS

NAME = "Sparring"
PROBE = Path(__file__).parent / "spar_probe.py"
DB_HOST, APP_HOST = "db", "app"
DEFAULT_DB_IMAGE = "postgres:16-alpine"
APP_SECONDS = 420  # building and running the app, the database and the prober, all together
KNOWN_KINDS = {k.value for k in Kind}


class Exchange(BaseModel):
    who: str
    method: str
    path: str
    status: int | None = None
    note: str = ""


class Probed(BaseModel):
    check: str
    proven: bool
    gap: str = ""
    kind: str = "other"
    severity: str = "medium"
    title: str = ""
    detail: str = ""
    advice: str = ""
    steps: list[Exchange] = []


class ProbeReport(BaseModel):
    probed: list[Probed] = []
    gaps: list[str] = []


def read_contract(folder: Path) -> dict[str, Any]:
    """Load and check the contract. Everything that could point the prober elsewhere is refused."""
    if not folder.is_dir():
        raise IntakeError("That folder does not exist.")
    where = folder / "suspectra.json"
    if not where.is_file():
        raise IntakeError(
            "Put a suspectra.json next to the app, describing its routes. See docs/SPARRING.md."
        )
    try:
        contract = json.loads(where.read_text("utf-8"))
    except ValueError as error:
        raise IntakeError(f"suspectra.json is not valid JSON: {error}") from error
    if not isinstance(contract, dict):
        raise IntakeError("suspectra.json must be a JSON object.")
    if not (folder / "Dockerfile").is_file() and not contract.get("image"):
        raise IntakeError('Add a Dockerfile for the app, or name a built image as "image" in suspectra.json.')
    checks = contract.get("checks")
    if (
        not isinstance(checks, list)
        or not checks
        or not all(isinstance(c, dict) and "id" in c for c in checks)
    ):
        raise IntakeError('suspectra.json needs "checks": a list of checks, each with an "id" and a "type".')
    if not _paths(contract.get("signup")):
        raise IntakeError('suspectra.json needs "signup": the route that makes a new user.')
    specs = [
        {"path": str(contract.get("health", "/"))},
        contract.get("signup"),
        contract.get("login"),
        *_check_specs(contract),
    ]
    for spec in specs:
        for value in _paths(spec):
            if not value.startswith("/"):
                raise IntakeError(
                    "Routes in suspectra.json must be paths starting with '/', not whole "
                    f"addresses. Found: {value!r}"
                )
    for check in checks:
        if check.get("type") not in CHECKS:
            raise IntakeError(f"Unknown check type {check.get('type')!r} in suspectra.json.")
    return contract


def _check_specs(contract: dict[str, Any]) -> list[Any]:
    found: list[Any] = []
    for check in contract.get("checks", []):
        if isinstance(check, dict):
            found += [value for value in check.values() if isinstance(value, dict) and "path" in value]
    return found


def _paths(spec: Any) -> list[str]:
    if isinstance(spec, dict) and isinstance(spec.get("path"), str):
        return [spec["path"]]
    return []


def network_args(net: str) -> list[str]:
    # --internal cuts the network off from the internet. This computer would still have an address in it, so
    # the app could reach services running here; the isolated mode (Docker 28 and newer) takes that away.
    isolated = "com.docker.network.bridge.gateway_mode_ipv4=isolated"
    return ["network", "create", "--internal", "--opt", isolated, net]


def open_network(net: str) -> None:
    """Create the network and make sure Docker really cut it off: an older one may ignore the setting."""
    made = docker.call(network_args(net), 60)
    if made.code:
        why = last_line(made.err)
    elif _cut_off(docker.call(["network", "inspect", "--format", "{{json .IPAM.Config}}", net], 30)):
        return
    else:
        why = "Docker kept a way to reach this computer"
    raise EngineFailure(f"could not make a closed network; Docker 28 or newer is needed ({why})")


def _cut_off(seen: Done) -> bool:
    """True only when Docker lists the network's addresses and none of them belongs to this computer."""
    try:
        ranges: Any = json.loads(seen.out) if seen.code == 0 else None
    except ValueError:
        return False
    return (
        isinstance(ranges, list)
        and bool(ranges)
        and all(isinstance(r, dict) and not r.get("Gateway") for r in ranges)
    )


def db_args(net: str, name: str, image: str, password: str) -> list[str]:
    return [
        "run",
        "--detach",
        f"--name={name}",
        f"--network={net}",
        f"--network-alias={DB_HOST}",
        "--read-only",
        "--tmpfs=/tmp",
        "--tmpfs=/run",
        "--tmpfs=/var/run/postgresql",
        "--tmpfs=/var/lib/postgresql/data",
        "--cap-drop=ALL",
        "--cap-add=CHOWN",
        "--cap-add=SETUID",
        "--cap-add=SETGID",
        "--cap-add=DAC_OVERRIDE",
        "--security-opt=no-new-privileges",
        "--memory=512m",
        "--pids-limit=200",
        "--log-driver=none",
        f"--env=POSTGRES_PASSWORD={password}",
        "--env=POSTGRES_USER=app",
        "--env=POSTGRES_DB=app",
        image,
    ]


def app_args(net: str, name: str, image: str, env: dict[str, str]) -> list[str]:
    """Start the app. There is deliberately no -p/--publish: the app is reachable only inside the network."""
    args = [
        "run",
        "--detach",
        f"--name={name}",
        f"--network={net}",
        f"--network-alias={APP_HOST}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=768m",
        "--pids-limit=300",
        "--log-driver=none",
    ]
    for key, value in env.items():
        args.append(f"--env={key}={value}")
    args.append(image)
    return args


def prober_args(net: str, base: str, image: str, contract: dict[str, Any]) -> list[str]:
    return [
        "run",
        "--rm",
        "--interactive",
        f"--network={net}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=512m",
        "--pids-limit=200",
        "--log-driver=none",
        f"--env=SPAR_BASE={base}",
        f"--env=SPAR_CONTRACT={json.dumps(contract)}",
        "--entrypoint=python",
        image,
        "-I",
        "-X",
        "utf8",
        "-",
    ]


def _started(done: Done, what: str) -> str:
    if done.code:
        raise EngineFailure(f"could not start the {what} ({last_line(done.err)})")
    return done.out.decode().strip()


def run_sparring(folder: Path, contract: dict[str, Any], image: str) -> ProbeReport:
    """Build and start everything on a fresh internal network, run the prober, then remove it all."""
    mark = secrets.token_hex(8)
    net, db, app = f"spar-net-{mark}", f"spar-db-{mark}", f"spar-app-{mark}"
    app_image = str(contract.get("image") or f"suspectra-app:{mark}")
    port = int(contract.get("port", 3000))
    password = secrets.token_hex(16)
    env = {
        key: value.replace("{{db_password}}", password).replace("{{port}}", str(port))
        for key, value in contract.get("env", {}).items()
    }
    env.setdefault("PORT", str(port))
    made: list[tuple[str, str]] = []
    try:
        open_network(net)
        if contract.get("database", "postgres"):
            made.append(("container", db))
            _started(
                docker.call(db_args(net, db, str(contract.get("db_image", DEFAULT_DB_IMAGE)), password), 180),
                "database",
            )
        if not contract.get("image"):
            build = docker.call(["build", "--quiet", "--tag", app_image, "--network=none", str(folder)], 600)
            _started(build, "app image")
            made.append(("image", app_image))
        made.append(("container", app))
        _started(docker.call(app_args(net, app, app_image, env), 120), "app")
        base = f"http://{APP_HOST}:{port}"
        done = docker.call(prober_args(net, base, image, contract), APP_SECONDS, PROBE.read_bytes())
        if done.code:
            raise EngineFailure(f"the prober stopped too early ({last_line(done.err)})")
        try:
            return ProbeReport.model_validate_json(done.out)
        except ValidationError as error:
            raise EngineFailure("the prober gave an answer that could not be read") from error
    finally:
        for kind, name in reversed(made):
            docker.call(
                ["rm", "--force", name] if kind == "container" else ["image", "rm", "--force", name], 60
            )
        docker.call(["network", "rm", "--force", net], 60)


def _finding(one: Probed) -> Finding:
    severity = Severity(one.severity) if one.severity in {s.value for s in Severity} else Severity.MEDIUM
    kind = Kind(one.kind) if one.kind in KNOWN_KINDS else Kind.OTHER
    steps = [
        f"{step.who}: {step.method} {step.path}"
        + (f" → {step.status}" if step.status else "")
        + (f" ({step.note})" if step.note else "")
        for step in one.steps
    ]
    return Finding(
        kind=kind,
        title=one.title or one.check,
        message=one.detail,
        advice=one.advice,
        severity=severity,
        proof=Proof.PROVEN,
        subject=one.check,
        steps=steps,
        sources=[Source(engine=NAME, rule=one.check, severity=severity)],
    )


def spar(folder: Path, image: str | None = None) -> Report:
    """Run sparring and return a report in the same shape as the other commands."""
    folder = folder.resolve()  # docker runs in a temp directory, so the build context must be absolute
    contract = read_contract(folder)
    target = folder.name
    fingerprint = hashlib.sha256(json.dumps(contract, sort_keys=True).encode()).hexdigest()[:16]

    def report(result: EngineResult, findings: list[Finding] | None = None) -> Report:
        return Report(
            version=__version__,
            mode="spar",
            target=target,
            fingerprint=fingerprint,
            files=0,
            engines=[result],
            findings=findings or [],
        )

    def made(status: Status, *reasons: str) -> EngineResult:
        return EngineResult(engine=NAME, version=__version__, status=status, reasons=list(reasons))

    if not docker.running():
        return report(made(Status.NOT_CHECKED, "needs Docker, which is not running"))
    try:
        probed = run_sparring(folder, contract, image or docker.image())
    except EngineFailure as failure:
        return report(made(Status.NOT_CHECKED, str(failure)))
    findings = [_finding(one) for one in probed.probed if one.proven]
    gaps = [*probed.gaps, *(f"{one.check}: {one.gap}" for one in probed.probed if one.gap and not one.proven)]
    result = made(Status.PARTLY if gaps else Status.CHECKED, *gaps)
    result.findings = findings
    return report(result, findings)
