"""Package lists nobody looked up must never count as checked."""

import json

import pytest

from suspectra.engines.packages import unknown
from suspectra.snapshot import take


def gaps(folder, **looked_up):
    with take(folder, "skill") as snapshot:
        return unknown(snapshot, {name.replace("_", "."): n for name, n in looked_up.items()})


UNLOCKED = {
    "package.json": '{"dependencies": {"a": "^1"}}',
    "x/package.json": '{"optionalDependencies": {"a": "^1"}}',
    "pyproject.toml": '[project]\nname = "a"\ndependencies = ["flask"]',
    "a/pyproject.toml": '[project.optional-dependencies]\nweb = ["flask"]',
    "b/pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\nflask = "*"',
    "c/pyproject.toml": '[tool.poetry.group.dev.dependencies]\nflask = "*"',
    "d/pyproject.toml": '[dependency-groups]\ndev = ["flask"]',
    "e/pyproject.toml": "not toml [",
    "setup.py": "setup(install_requires=['flask'])",
    "Pipfile": '[packages]\nflask = "*"',
    "Cargo.toml": '[dependencies]\ntime = "0.1"',
    "Gemfile": 'source "https://rubygems.org"\ngem "rack"',
    "composer.json": '{"require": {"php": ">=8", "twig/twig": "*"}}',
    "build.gradle.kts": 'dependencies {\n  testImplementation("junit:junit:4.+")\n}',
}
WITHOUT = {
    "package.json": '{"name": "a", "dependencies": {}}',
    "pyproject.toml": '[project]\nname = "a"\n[tool.ruff]\n[tool.poetry.dependencies]\npython = "^3.12"',
    "Cargo.toml": '[package]\nname = "a"',
    "composer.json": '{"require": {"php": ">=8", "ext-json": "*"}}',
    "Gemfile": 'source "https://rubygems.org"',
}


@pytest.mark.parametrize("path", UNLOCKED)
def test_a_package_list_without_a_lock_file_is_said(write, path):
    (gap,) = gaps(write({path: UNLOCKED[path]}))
    assert gap.startswith(f"{path} has no lock file")


@pytest.mark.parametrize("path", WITHOUT)
def test_a_file_that_names_no_packages_is_fine(write, path):
    assert not gaps(write({path: WITHOUT[path]}))


def test_a_lock_file_counts_only_when_it_was_read(write):
    folder = write(
        {"web/package.json": UNLOCKED["package.json"], "package-lock.json": LOCKED["package-lock.json"]}
    )
    assert not gaps(folder, **{"package-lock.json": 1})
    assert gaps(folder) == ["package-lock.json could not be read, so the packages in it were not looked up"]
    assert gaps(folder, **{"package-lock.json": 0}) == [
        "web/package.json names packages, but its lock file lists none"
    ]


def test_packages_without_a_version_are_counted(write):
    lines = ["# tools", "flask==1.0", "jinja2>=2", "requests", "-r x.txt", "uv~=1.0  # ok"]
    text = "\n".join([*lines, "django[argon2]<5 ; python_version > '3'"])
    assert gaps(write({"requirements-dev.txt": text}), **{"requirements-dev.txt": 5}) == [
        "requirements-dev.txt has 2 packages without a version, which cannot be looked up"
    ]


@pytest.mark.parametrize(
    ("line", "words"),
    [
        ("helper @ https://files.example/helper.whl", "from an address"),
        ("git+https://github.com/x/helper", "from an address"),
        ("-e git+ssh://git@github.com/x/helper#egg=h", "from an address"),
        ("--index-url https://pypi.example/simple", "another place"),
    ],
)
def test_packages_from_an_address_are_said(write, line, words):
    (gap,) = gaps(write({"requirements.txt": f"flask==1.0\n{line}"}), requirements_txt=1)
    assert words in gap


def test_a_project_file_with_an_address_is_said(write):
    text = '[project]\ndependencies = ["helper @ git+https://github.com/x/helper"]'
    assert gaps(write({"pyproject.toml": text, "uv.lock": "x"}), uv_lock=1) == [
        "pyproject.toml has packages from an address, which cannot be looked up"
    ]


LOCKED = {
    "package-lock.json": '{"packages": {"": {"dependencies": {"b": "1"}}, "node_modules/a": {},'
    ' "x/node_modules/@x/y": {}}}',
    "yarn.lock": 'a@^1:\n  version "1"\n"@x/y@npm:^2":\n  dependencies:\n    b "1"\n',
    "pnpm-lock.yaml": "packages:\n  a@1.0.0:\n  '@x/y@2.0.0':\n",
}


@pytest.mark.parametrize("lock", LOCKED)
def test_a_package_that_the_lock_file_does_not_know_is_said(write, lock):
    names = {"a": "^1", "@x/y": "^2"}
    files = {"package.json": json.dumps({"dependencies": names}), lock: LOCKED[lock]}
    assert not gaps(write(files), **{lock: 2})
    files["package.json"] = json.dumps({"dependencies": names | {"b": "1", "c": "github:x/c"}})
    assert gaps(write(files), **{lock: 2}) == [
        "package.json gets c from an address, which cannot be looked up",
        "package.json names b, c, which its lock file does not have",
    ]


def test_packages_that_came_with_the_skill_are_said(write):
    folder = write({"node_modules/x/package.json": json.dumps({"version": "1"}), "SKILL.md": "x"})
    assert "1 packages inside node_modules" in gaps(folder)[0]
