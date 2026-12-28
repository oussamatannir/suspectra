"""Start another program with a time limit, an output limit and none of the user's passwords."""

import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

MAX_OUTPUT_BYTES = 50_000_000
# Everything else in the user's environment (API keys, tokens) is kept away from the engines.
PASSED_ON: tuple[str, ...] = (
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "LANG",
    "LC_ALL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
)
PASSED_ON += ("NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "NUMBER_OF_PROCESSORS")


class EngineFailure(Exception):
    """The engine gave no usable answer. The message is shown to the user."""


@dataclass(frozen=True)
class Done:
    code: int
    out: bytes
    err: str


def environment(home: Path) -> dict[str, str]:
    env = {name: os.environ[name] for name in PASSED_ON if name in os.environ}
    system = [str(Path(env["SYSTEMROOT"]) / "System32")] if "SYSTEMROOT" in env else ["/usr/bin", "/bin"]
    places = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR", "XDG_CONFIG_HOME")
    return (
        env
        | dict.fromkeys(places, str(home))
        | {
            "PATH": os.pathsep.join(system),
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "NO_COLOR": "1",
            "TERM": "dumb",
        }
    )


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Stop the program and everything it started."""
    if sys.platform == "win32":
        killer = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
        subprocess.run([str(killer), "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False)
    else:
        os.killpg(process.pid, signal.SIGKILL)
    process.kill()
    process.wait(timeout=10)


def run(
    args: list[str], work: Path, timeout: float, stdin: bytes = b"", extra: dict[str, str] | None = None
) -> Done:
    """Run inside `work`, an empty folder, so nothing in the scanned files is picked up as settings."""
    with tempfile.TemporaryFile() as given, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        given.write(stdin)
        given.seek(0)
        try:
            process = subprocess.Popen(
                args,
                cwd=work,
                env=environment(work) | (extra or {}),
                stdin=given,
                stdout=out,
                stderr=err,
                start_new_session=os.name != "nt",
            )
        except OSError as error:
            raise EngineFailure(f"could not start ({error.strerror})") from error
        end = time.monotonic() + timeout
        try:
            while True:
                try:
                    code = process.wait(timeout=0.1)
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic() > end:
                        raise EngineFailure(
                            f"took longer than {timeout:.0f} seconds and was stopped"
                        ) from None
                    if max(os.fstat(out.fileno()).st_size, os.fstat(err.fileno()).st_size) > MAX_OUTPUT_BYTES:
                        raise EngineFailure("printed far too much and was stopped") from None
        finally:
            if process.poll() is None:
                _stop(process)
        if os.fstat(out.fileno()).st_size > MAX_OUTPUT_BYTES:
            raise EngineFailure("printed far too much")
        out.seek(0)
        err.seek(0)
        return Done(code, out.read(), err.read(200_000).decode("utf-8", "replace"))
