"""The guides must keep telling the truth: every test, field and file they name has to exist."""

import re
from pathlib import Path

from suspectra.spar import Check

ROOT = Path(__file__).resolve().parents[1]


def test_every_test_named_in_the_threat_model_exists():
    page = (ROOT / "docs/THREAT-MODEL.md").read_text("utf-8")
    file, named = "", 0
    for path, name in re.findall(r"`((?:tests/|bench/|src/)[\w/.-]+)?(?:::(\w+))?`", page):
        file = path or file
        if path:
            assert (ROOT / path).is_file(), path
        if name:
            named += 1
            assert f"def {name}(" in (ROOT / file).read_text("utf-8"), f"{file}::{name}"
    assert named > 20


def test_every_field_of_a_check_is_explained():
    page = (ROOT / "docs/SPARRING.md").read_text("utf-8")
    assert not [name for name in Check.model_fields if f"`{name}`" not in page and f'"{name}"' not in page]
