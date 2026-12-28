import os
import secrets
import string
from collections.abc import Callable
from pathlib import Path

import pytest

from suspectra import docker

SHOP = """const express = require('express');const { exec } = require('child_process'); const app = express();
app.get('/find', (req, res) => {
  db.query("select * from items where name = '" + req.query.name + "'");
  exec('ping ' + req.query.host);
});
"""
WORKFLOW = """on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.event.pull_request.head.sha }}"}
      - run: echo "${{ github.event.pull_request.title }}"
"""
LODASH = """{"name": "shop", "version": "1.0.0", "lockfileVersion": 3, "packages": {
 "": {"name": "shop", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
 "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}
}}
"""
CLEAN_SKILL = """---
name: notes-helper
description: Tidies notes into a list.
---
# Notes helper
Turn the notes the user gives you into a short list. Keep the user's own words.
"""

Write = Callable[[dict[str, str]], Path]


def fake_token() -> str:
    """Looks like a GitHub key but is random. Made on the spot, so none is stored in this project."""
    return "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


@pytest.fixture
def write(tmp_path: Path) -> Write:
    def make(files: dict[str, str]) -> Path:
        folder = tmp_path / "target"
        for name, text in files.items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(text, "utf-8")
        return folder

    return make


@pytest.fixture(autouse=True)
def own_home(tmp_path: Path, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests never touch the real engines or saved results."""
    if any(request.node.get_closest_marker(name) for name in ("engines", "box", "spar")):
        return
    monkeypatch.setenv("SUSPECTRA_HOME", str(tmp_path / "home"))

    def no_docker() -> str:
        raise docker.DockerProblem("needs Docker, which is not installed")

    monkeypatch.setattr(docker, "program", no_docker)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if config.getoption("-m") or os.environ.get("SUSPECTRA_TEST_ENGINES"):
        return
    for item in items:
        for marker in ("engines", "box", "spar"):
            if item.get_closest_marker(marker):
                item.add_marker(pytest.mark.skip(reason=f"run with: pytest -m {marker}"))
