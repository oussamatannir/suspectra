import sys
import time

import pytest

from suspectra import process
from suspectra.process import EngineFailure, run


def python(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def test_output_and_exit_code_come_back(tmp_path):
    done = run(python("import sys; print('hi'); sys.exit(3)"), tmp_path, 30)
    assert (done.code, done.out.strip()) == (3, b"hi")


def test_a_stuck_program_and_its_children_are_stopped(tmp_path):
    mark = tmp_path / "still-alive"
    child = f"import time,pathlib; time.sleep(4); pathlib.Path({str(mark)!r}).touch()"
    parent = f"import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',{child!r}]); time.sleep(60)"
    start = time.monotonic()
    with pytest.raises(EngineFailure, match="longer than"):
        run(python(parent), tmp_path, 1.5)
    assert time.monotonic() - start < 15
    time.sleep(5)
    assert not mark.exists()


def test_endless_output_is_stopped(tmp_path, monkeypatch):
    monkeypatch.setattr(process, "MAX_OUTPUT_BYTES", 100_000)
    with pytest.raises(EngineFailure, match="far too much"):
        run(python("while True: print('x' * 1000)"), tmp_path, 30)


def test_a_missing_program_is_a_clear_failure(tmp_path):
    with pytest.raises(EngineFailure, match="could not start"):
        run([str(tmp_path / "nothing-here")], tmp_path, 5)


def test_engines_do_not_get_the_users_keys_or_home_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "not-for-you")
    done = run(python("import os,pathlib; print(dict(os.environ), pathlib.Path.home())"), tmp_path, 30)
    assert b"not-for-you" not in done.out
    assert done.out.strip().endswith(str(tmp_path).encode())
