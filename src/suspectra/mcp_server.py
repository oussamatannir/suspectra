"""An MCP server, so an AI agent can run Suspectra itself: check a skill, scan a project, or spar an app.

It runs over stdio, so the agent's host owns it and no port is opened. Each tool returns the same report
the command line does, with a short verdict, so an agent can find a problem, fix it, and check the fix.
Nothing here reaches the internet beyond what the engines themselves download.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcp.server import MCPServer

from suspectra import runner
from suspectra.cache import Cache
from suspectra.findings import Report, Severity
from suspectra.report import render
from suspectra.show import verdict
from suspectra.snapshot import IntakeError

mcp = MCPServer("Suspectra")


def _exit_code(report: Report, fail_on: Severity = Severity.MEDIUM) -> int:
    if any(f.severity.rank >= fail_on.rank for f in report.findings):
        return 1
    return 0 if report.complete else 3


def _result(report: Report, save_report_to: str | None) -> dict[str, Any]:
    if save_report_to:
        Path(save_report_to).write_text(render(report), "utf-8")
    return {
        "verdict": verdict(report).plain,
        "complete": report.complete,
        "exit_code": _exit_code(report),
        "problems": len(report.serious),
        "small_notes": len(report.findings) - len(report.serious),
        "report": report.model_dump(mode="json"),
    }


@mcp.tool()
def check_skill(path: str, save_report_to: str | None = None) -> dict[str, Any]:
    """Check whether an AI skill is safe to install. Reads its files and runs its scripts in a sealed box.

    `path` is a folder or a GitHub link. Pass `save_report_to` to also write an HTML replay report there.
    """
    from suspectra.link import download, is_link

    try:
        if is_link(path):
            with download(path) as got:
                report = runner.scan(
                    got.folder, "skill", cache=Cache(enabled=False), unread=got.unread, notes=got.notes
                )
        else:
            report = runner.scan(Path(path), "skill", cache=Cache(enabled=False))
    except IntakeError as error:
        return {"error": str(error)}
    return _result(report, save_report_to)


@mcp.tool()
def check_project(path: str, save_report_to: str | None = None) -> dict[str, Any]:
    """Scan your own project for risky code, leaked keys, old packages and weak automation."""
    try:
        report = runner.scan(Path(path), "scan", cache=Cache(enabled=False))
    except IntakeError as error:
        return {"error": str(error)}
    return _result(report, save_report_to)


@mcp.tool()
def spar_app(path: str, save_report_to: str | None = None) -> dict[str, Any]:
    """Attack a private copy of your own web app as fake users, proving which weaknesses are real.

    The app, a throwaway database and the prober run inside Docker on an internal network with no open
    port, so only the app Suspectra starts is reachable. `path` needs a suspectra.json and a Dockerfile.
    Run it again after a fix to confirm the finding is gone.
    """
    from suspectra.spar import spar

    try:
        report = spar(Path(path))
    except IntakeError as error:
        return {"error": str(error)}
    return _result(report, save_report_to)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
