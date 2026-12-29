import hashlib
import io
import os
import re
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from suspectra import install, pins
from suspectra.install import LOCK, InstallError, State, Toolbox, fetch, this_platform


def pinned(data: bytes, asset: str = "tool.bin"):
    sha = hashlib.sha256(data).hexdigest()
    return replace(pins.GITLEAKS, name="Tool", program="tool", assets={this_platform(): (asset, sha)})


def test_right_file_is_installed_and_later_changes_are_noticed(tmp_path):
    pin, tools = pinned(b"good"), Toolbox(tmp_path, lambda url: b"good")
    assert tools.state(pin) is State.MISSING
    tools.install(pin)
    assert tools.state(pin) is State.READY
    assert (tmp_path / "engines" / f"tool-{pin.version}.json").is_file()
    tools.program(pin).write_bytes(b"evil")
    assert tools.state(pin) is State.CHANGED
    tools.install(pin)
    assert tools.state(pin) is State.READY
    (tools.place(pin) / "extra.dll").write_bytes(b"added")
    assert tools.state(pin) is State.CHANGED


@pytest.mark.parametrize("packages", ["Lib/site-packages", "lib/python3.13/site-packages"])
def test_a_change_in_any_package_of_skillspector_is_noticed(tmp_path, monkeypatch, packages):
    tools = Toolbox(tmp_path)
    place = tools.place(pins.SKILLSPECTOR)
    files = [place / packages / p for p in ("skillspector/a.py", "httpx/b.py", "httpx/__pycache__/b.pyc")]

    def fake(where):
        for file in files:
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("good")

    monkeypatch.setattr(tools, "_install_skillspector", fake)
    for changed in (*files, place / packages / "evil.pth", place / "python.exe"):
        tools.install(pins.SKILLSPECTOR)
        assert tools.state(pins.SKILLSPECTOR) is State.READY
        changed.write_text("changed")
        assert tools.state(pins.SKILLSPECTOR) is State.CHANGED, changed
    tools.install(pins.SKILLSPECTOR)
    old = files[0].stat()
    files[0].write_text("evil")  # the same size, and the old time is put back
    os.utime(files[0], ns=(old.st_atime_ns, old.st_mtime_ns))
    assert tools.state(pins.SKILLSPECTOR) is State.CHANGED


def test_wrong_file_is_refused_and_nothing_is_left_behind(tmp_path):
    pin, tools = pinned(b"good"), Toolbox(tmp_path, lambda url: b"evil")
    with pytest.raises(InstallError, match="wrong fingerprint"):
        tools.install(pin)
    assert tools.state(pin) is State.MISSING
    assert not tools.program(pin).exists()


def test_a_briefly_locked_folder_is_tried_again(tmp_path, monkeypatch):
    real, tries = Path.replace, []

    def locked_twice(self, target):
        tries.append(target)
        if len(tries) < 3:
            raise PermissionError
        return real(self, target)

    monkeypatch.setattr(Path, "replace", locked_twice)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    pin, tools = pinned(b"good"), Toolbox(tmp_path, lambda url: b"good")
    tools.install(pin)
    assert tools.state(pin) is State.READY


def test_archive_without_the_program_is_refused(tmp_path):
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w") as archive:
        archive.writestr("readme.txt", "hi")
    tools = Toolbox(tmp_path, lambda url: box.getvalue())
    with pytest.raises(InstallError, match="expected program"):
        tools.install(pinned(box.getvalue(), "tool.zip"))


def test_only_https_is_downloaded():
    with pytest.raises(InstallError, match="https"):
        fetch("http://example.invalid/x")


def test_every_pin_is_exact():
    for pin in pins.PINS[:-1]:  # the last one is our own box, built on the spot
        assert pin.licence
        assert pin.page.startswith("https://github.com/")
        for _, sha in pin.assets.values():
            assert re.fullmatch(r"[0-9a-f]{64}", sha), pin.name
        assert pin.assets or pin is pins.SKILLSPECTOR
        assert not pin.url or pin.url.startswith("https://")


def test_skillspector_lock_matches_the_pin_and_has_fingerprints():
    text = LOCK.read_text("utf-8")
    assert f"skillspector=={pins.SKILLSPECTOR.version}" in text
    packages = re.split(r"\n(?=\S)", text.strip())
    assert len(packages) > 50
    assert all("==" in p and "--hash=sha256:" in p for p in packages)


def test_a_broken_download_goes_on_where_it_stopped(monkeypatch):
    class Reply:
        def __init__(self, status, blocks, left=0):
            self.status, self.blocks, self.length = status, list(blocks), left

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def read1(self, _):
            block = self.blocks.pop(0) if self.blocks else b""
            if block is None:
                raise TimeoutError("timed out")
            return block

    replies = [Reply(200, [b"ab", None]), Reply(206, [b"cd"], left=2), Reply(206, [b"ef"])]
    asked = []
    monkeypatch.setattr(install.time, "sleep", lambda _: None)
    monkeypatch.setattr(
        install.urllib.request,
        "urlopen",
        lambda request, timeout: asked.append(request.get_header("Range")) or replies.pop(0),
    )
    assert fetch("https://example.invalid/x") == b"abcdef"
    assert asked == [None, "bytes=2-", "bytes=4-"]
