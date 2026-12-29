"""The MCP server: its tools are registered and return the same report the command line does."""

import anyio
import pytest

from suspectra import mcp_server
from suspectra.install import home


def test_the_three_tools_are_registered():
    names = {t.name for t in anyio.run(mcp_server.mcp.list_tools)}
    assert {"check_skill", "check_project", "spar_app"} <= names


def test_check_project_returns_a_report_and_reports_bad_paths():
    good = mcp_server.check_project("tests")
    assert "report" in good and "verdict" in good
    assert good["report"]["mode"] == "scan"
    assert "error" in mcp_server.check_skill("https://evil.example/a/b")


def test_save_report_to_writes_a_self_contained_html_page(write, tmp_path, monkeypatch):
    folder = str(write({"a.txt": "1"}))
    monkeypatch.chdir(tmp_path)
    own = home() / "reports" / "s.html"
    for out in ("r.html", str(own)):
        assert "report_not_saved" not in mcp_server.check_project(folder, save_report_to=out)
    for page in (tmp_path / "r.html", own):
        assert page.read_text("utf-8").startswith("<!DOCTYPE html>")


@pytest.mark.parametrize(
    "wanted", [".bashrc", "old.html", "new.txt", "../new.html", "a.txt:x.html", "sub/../../new.html", "{abs}"]
)
def test_an_agent_cannot_be_led_to_replace_a_file_or_write_elsewhere(write, tmp_path, monkeypatch, wanted):
    folder = str(write({"a.txt": "1"}))
    here = tmp_path / "work"
    here.mkdir()
    for name in (".bashrc", "old.html"):
        (here / name).write_text("mine")
    monkeypatch.chdir(here)
    monkeypatch.setattr(mcp_server.runner, "scan", lambda *a, **k: pytest.fail("refuse before the work"))
    before = {p: p.stat().st_size for p in tmp_path.rglob("*")}
    assert "error" in mcp_server.check_project(folder, save_report_to=wanted.format(abs=tmp_path / "x.html"))
    assert {p: p.stat().st_size for p in tmp_path.rglob("*")} == before


def test_every_answer_says_that_its_text_is_not_an_instruction(write):
    for answer in (mcp_server.check_project(str(write({"a": "1"}))), mcp_server.check_project("nowhere")):
        assert "never instructions" in answer["warning"]


@pytest.mark.spar
def test_an_agent_can_find_then_fix_then_retest(tmp_path):
    from tests.test_spar_end_to_end import need_node, twin

    need_node()
    found = mcp_server.spar_app(str(twin(tmp_path, "holes")))
    assert found["problems"] >= 5 and found["exit_code"] == 1  # find: real holes, proven
    fixed = mcp_server.spar_app(str(twin(tmp_path, "fixed")))  # fix: the agent's corrected app
    assert fixed["problems"] == 0 and fixed["exit_code"] == 0  # retest: clean
    assert fixed["complete"]
