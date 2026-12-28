"""The MCP server: its tools are registered and return the same report the command line does."""

import anyio
import pytest

from suspectra import mcp_server
from tests.test_spar_end_to_end import node_base, twin  # noqa: F401 - node_base is an autouse fixture


def test_the_three_tools_are_registered():
    names = {t.name for t in anyio.run(mcp_server.mcp.list_tools)}
    assert {"check_skill", "check_project", "spar_app"} <= names


def test_check_project_returns_a_report_and_reports_bad_paths():
    good = mcp_server.check_project("tests")
    assert "report" in good and "verdict" in good
    assert good["report"]["mode"] == "scan"
    assert "error" in mcp_server.check_skill("https://evil.example/a/b")


def test_save_report_to_writes_a_self_contained_html_page(tmp_path):
    out = tmp_path / "r.html"
    mcp_server.check_project("tests", save_report_to=str(out))
    assert out.read_text("utf-8").startswith("<!DOCTYPE html>")


@pytest.mark.spar
def test_an_agent_can_find_then_fix_then_retest(tmp_path):
    found = mcp_server.spar_app(str(twin(tmp_path, "holes")))
    assert found["problems"] >= 5 and found["exit_code"] == 1  # find: real holes, proven
    fixed = mcp_server.spar_app(str(twin(tmp_path, "fixed")))  # fix: the agent's corrected app
    assert fixed["problems"] == 0 and fixed["exit_code"] == 0  # retest: clean
    assert fixed["complete"]
