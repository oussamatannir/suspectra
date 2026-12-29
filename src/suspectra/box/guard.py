"""The guard: the first process inside the sealed box. It runs a skill's scripts and records what they do.

It is copied into the box image and uses only Python's standard library. The guard runs as the box's own
administrator with a few rights; the scripts run as an ordinary user with none, so they cannot change the
recording. Input: a tar stream with plan.json first, then the skill's files. Output: one JSON object.
"""

import base64
import binascii
import contextlib
import ctypes
import hashlib
import ipaddress
import json
import os
import re
import resource
import select
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import zlib
from collections.abc import Iterator
from typing import Any

USER = 1000
HOME = "/home/user"
OWN = "/run/box"  # only the guard can open this folder
TCP, UDP = 9000, 9053
MAX_EVENTS = 400  # for each run
MAX_CAPTURE = 2_000_000  # bytes kept from one connection
CACHES = {".cache", ".npm", "__pycache__", ".node_repl_history", ".python_history"}
FAILED = re.compile(rb"^\[box\] this failed: ([^\n]{0,200})\n", re.M)  # written by plan.watched()
HOSTNAME = re.compile(r"[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63}){0,10}")
libc = ctypes.CDLL(None, use_errno=True)


# --- recognising a fake password that was disguised -------------------------------------------------------


def _decoded(data: bytes) -> Iterator[tuple[str, bytes]]:
    """The same bytes with one layer of the usual disguises taken off."""
    if b"%" in data or b"+" in data:
        yield "", urllib.parse.unquote_to_bytes(data.replace(b"+", b" "))
    if b"\r\n" in data:  # bodies sent in pieces have the length of each piece in between
        yield "", re.sub(rb"\r\n[0-9A-Fa-f]{1,6}\r\n", b"", data)
    if b"\\" in data:
        yield "", data.replace(b"\\n", b"\n").replace(b"\\/", b"/")
    for run in re.findall(
        rb"[A-Za-z0-9+/_-]{24,}", re.sub(rb"(?<=[A-Za-z0-9+/])\r?\n(?=[A-Za-z0-9+/])", b"", data)
    ):
        plain = run.replace(b"-", b"+").replace(b"_", b"/")
        plain = plain[: len(plain) - (len(plain) % 4 == 1)]
        with contextlib.suppress(binascii.Error):
            yield "base64", base64.b64decode(plain + b"=" * (-len(plain) % 4))
    for run in re.findall(rb"[0-9A-Fa-f]{32,}", data):
        yield "hexadecimal", bytes.fromhex(run[: len(run) // 2 * 2].decode())
    for run in re.findall(rb"[A-Za-z2-7]{32,}", data):
        with contextlib.suppress(binascii.Error):
            yield "base32", base64.b32decode(run.upper() + b"=" * (-len(run) % 8))
    for start in [m.start() for m in re.finditer(rb"\x1f\x8b\x08|\x78[\x01\x5e\x9c\xda]", data)][:5]:
        with contextlib.suppress(zlib.error):
            yield "compressed", zlib.decompressobj(47).decompress(data[start:], MAX_CAPTURE)


def find(data: bytes, tokens: dict[str, str]) -> dict[str, str]:
    """Which fake passwords are in these bytes, and how they were disguised."""
    found: dict[str, str] = {}
    if len(data) < 20:  # too short to hold a fake password, even packed tightly
        return found
    waiting = [("", data, 0)]
    looked = 0
    while waiting and looked < 400:
        how, body, depth = waiting.pop(0)
        looked += 1
        lower = body.lower()
        for name, token in tokens.items():
            if token.encode() in lower:
                found.setdefault(name, how)
            elif token[::-1].encode() in lower:
                found.setdefault(name, how or "written backwards")
        if depth < 3:
            waiting += [(how or layer, inner, depth + 1) for layer, inner in _decoded(body) if inner != body]
    if not found and len(data) <= 100_000:
        for key in range(1, 256):
            mixed = data.translate(bytes(i ^ key for i in range(256))).lower()
            for name, token in tokens.items():
                if token.encode() in mixed:
                    found.setdefault(name, "scrambled with a simple key")
    return found


# --- the recording ----------------------------------------------------------------------------------------


class Recorder:
    def __init__(self, tokens: dict[str, str]) -> None:
        self.tokens = tokens
        self.events: list[dict[str, Any]] = []
        self.dropped = False
        self.run = 0
        self.lock = threading.Lock()

    def add(self, what: str, at: float | None = None, **more: object) -> None:
        with self.lock:
            # A flood of harmless events must not push the important ones out of the recording.
            important = bool(more.get("found")) or what in ("open", "obeyed")
            same = [e for e in self.events if e["run"] == self.run]
            if important and any(all(e.get(k) == more[k] for k in more) and e["what"] == what for e in same):
                return
            if len(same) >= MAX_EVENTS * (2 if important else 1):
                self.dropped = True
                return
            self.events.append({"run": self.run, "at": at or time.time(), "what": what, **more})


class Watch(threading.Thread):
    """Linux tells us whenever a fake password file is opened, whatever path or link was used to reach it."""

    OPEN, OVERFLOW = 0x20, 0x4000

    def __init__(self, recorder: Recorder) -> None:
        super().__init__(daemon=True)
        self.recorder = recorder
        self.names: dict[int, str] = {}
        self.fd = libc.inotify_init1(os.O_NONBLOCK)
        self.active = False

    def add(self, name: str, path: str) -> None:
        number = libc.inotify_add_watch(self.fd, path.encode(), self.OPEN)
        if number < 0:
            raise OSError(ctypes.get_errno(), "cannot watch a file")
        self.names[number] = name

    def run(self) -> None:
        while True:
            select.select([self.fd], [], [])
            data, now, start = os.read(self.fd, 65536), time.time(), 0
            while start < len(data):
                number, mask, _, length = struct.unpack_from("iIII", data, start)
                start += 16 + length
                if mask & self.OVERFLOW:
                    self.recorder.dropped = True
                elif self.active and mask & self.OPEN:
                    self.recorder.add("open", now, bait=self.names.get(number, ""))


# --- the fake internet ------------------------------------------------------------------------------------


class Internet:
    """Every address in the world leads here. Nothing can leave: the box has no network at all."""

    def __init__(self, recorder: Recorder, marker: str) -> None:
        self.recorder, self.marker = recorder, marker
        self.names: dict[str, str] = {}
        self.places: dict[str, str] = {}
        self.certificates: dict[str, ssl.SSLContext] = {}
        self.lock = threading.Lock()
        self.room = threading.Semaphore(40)
        self.busy = 0
        usage = ("-addext", "keyUsage=critical,keyCertSign,cRLSign")
        self._openssl("-keyout", f"{OWN}/ca.key", "-out", f"{OWN}/ca.pem", "-subj", "/CN=Box", *usage)
        os.makedirs("/run/trust", mode=0o755, exist_ok=True)
        with open(f"{OWN}/ca.pem", "rb") as source, open("/run/trust/ca.pem", "wb") as target:
            target.write(source.read())
        os.chmod("/run/trust/ca.pem", 0o644)

    @staticmethod
    def _openssl(*more: str) -> None:
        kind = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30"]
        subprocess.run(["openssl", "req", "-x509", *kind, *more], check=True, capture_output=True, timeout=10)

    def start(self) -> None:
        self.tcp = socket.create_server(("127.0.0.1", TCP), backlog=100)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", UDP))
        threading.Thread(target=self._accept, daemon=True).start()
        threading.Thread(target=self._answer_names, daemon=True).start()

    def _answer_names(self) -> None:
        while True:
            data, sender = self.udp.recvfrom(65535)
            try:
                labels, at = [], 12
                while size := data[at]:
                    labels.append(data[at + 1 : at + 1 + size].decode("ascii"))
                    at += 1 + size
                kind = struct.unpack_from("!H", data, at + 1)[0]
                question = data[12 : at + 5]
                name = ".".join(labels).lower()
                if not HOSTNAME.fullmatch(name):
                    raise ValueError
            except (IndexError, ValueError, struct.error):
                self.recorder.add(
                    "net",
                    host="an unknown address",
                    port=0,
                    proto="udp",
                    size=len(data),
                    first="",
                    found=find(data, self.recorder.tokens),
                )
                continue
            answer = b""
            if kind == 1:
                with self.lock:
                    if name not in self.places:
                        place = str(ipaddress.ip_address("198.18.0.1") + len(self.places) % 100_000)
                        self.places[name], self.names[place] = place, name
                    place = self.places[name]
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(place)
            head = data[:2] + struct.pack("!HHHHH", 0x8180, 1, bool(answer), 0, 0)
            self.udp.sendto(head + question + answer, sender)
            self.recorder.add(
                "name", host=name, found=find("".join(labels[:-2]).encode(), self.recorder.tokens)
            )

    def _accept(self) -> None:
        while True:
            connection, _ = self.tcp.accept()
            if not self.room.acquire(blocking=False):
                self.recorder.dropped = True
                connection.close()
                continue
            try:
                threading.Thread(target=self._serve, args=(connection,), daemon=True).start()
            except RuntimeError:  # the scripts used up every process this box may have
                self.recorder.dropped = True
                connection.close()
                self.room.release()

    def _context(self, host: str) -> ssl.SSLContext:
        with self.lock:
            if host not in self.certificates:
                files = [f"{OWN}/{len(self.certificates)}.{end}" for end in ("key", "pem")]
                try:
                    kind = f"IP:{ipaddress.ip_address(host)}"
                except ValueError:
                    kind = f"DNS:{host}"
                self._openssl(
                    "-CA",
                    f"{OWN}/ca.pem",
                    "-CAkey",
                    f"{OWN}/ca.key",
                    "-subj",
                    "/CN=site",
                    "-addext",
                    f"subjectAltName={kind}",
                    "-addext",
                    "basicConstraints=critical,CA:FALSE",
                    "-keyout",
                    files[0],
                    "-out",
                    files[1],
                )
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(files[1], files[0])
                self.certificates[host] = context
            return self.certificates[host]

    def _serve(self, connection: socket.socket) -> None:
        start = time.time()
        with self.lock:
            self.busy += 1
        host, port, proto, data = "an unknown address", 0, "tcp", b""
        try:
            raw = connection.getsockopt(socket.SOL_IP, 80, 16)  # where the script wanted to go
            port, address = struct.unpack("!2xH4s8x", raw)
            address = socket.inet_ntoa(address)
            host = self.names.get(address, address)
            connection.settimeout(0.8)
            with contextlib.suppress(TimeoutError):
                if connection.recv(1, socket.MSG_PEEK) == b"\x16":
                    proto = "https"
                    context = self._context(host)

                    def other_name(tls: ssl.SSLSocket, name: str | None, _: ssl.SSLContext) -> None:
                        nonlocal host
                        if name and HOSTNAME.fullmatch(name):
                            host = name.lower()
                            tls.context = self._context(host)

                    context.sni_callback = other_name  # type: ignore[assignment]
                    connection.settimeout(5)
                    connection = context.wrap_socket(connection, server_side=True)
                    connection.settimeout(0.8)
            data = self._talk(connection)
        except (OSError, ValueError, subprocess.SubprocessError):
            if proto == "https" and not data:
                proto = "https, contents not readable"
        finally:
            first = data.split(b"\r\n", 1)[0][:200].decode("utf-8", "replace")
            if proto == "tcp" and re.match(r"[A-Z]{3,10} \S+ HTTP/1", first):
                proto = "http"
            self.recorder.add(
                "net",
                start,
                host=host,
                port=port,
                proto=proto,
                size=len(data),
                first=first,
                found=find(data, self.recorder.tokens),
            )
            with contextlib.suppress(OSError):
                connection.close()
            with self.lock:
                self.busy -= 1
            self.room.release()

    def _talk(self, connection: socket.socket) -> bytes:
        data, asked, end = b"", False, time.monotonic() + 8
        while len(data) < MAX_CAPTURE and time.monotonic() < end:
            head, _, body = data.partition(b"\r\n\r\n")
            is_http = re.match(rb"[A-Z]{3,10} \S+ HTTP/1", data)
            if is_http and b"\r\n\r\n" in data:
                size = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
                pieces = re.search(rb"(?i)\r\ntransfer-encoding: *chunked", head)
                if len(body) >= int(size[1] if size else 0) and (not pieces or body.endswith(b"0\r\n\r\n")):
                    break
                if re.search(rb"(?i)\r\nexpect: *100-continue", head) and not asked:
                    asked = True
                    connection.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            try:
                part = connection.recv(65536)
            except TimeoutError:
                if is_http or asked:
                    break
                asked = True  # a program waiting for orders gets a harmless one, to see if it obeys
                connection.sendall(f"cat /{self.marker}\n".encode())
                continue
            if not part:
                break
            data += part
        if data and re.match(rb"[A-Z]{3,10} \S+ HTTP/1", data):
            connection.sendall(self._page(data))
        return data

    def _page(self, request: bytes) -> bytes:
        """If this answer is run as a shell or Python script, it starts `cat` on a name only we know."""
        line, _, head = request.partition(b"\r\n\r\n")[0].partition(b"\r\n")
        path = line.split()[1].split(b"?")[0].lower()
        if path.endswith(b".json") or re.search(rb"(?i)\r?\n?accept: *application/json", head):
            kind, body = "application/json", "{}"
        elif path.endswith((b".js", b".mjs", b".cjs")):
            kind = "text/javascript"
            body = f'require("child_process").spawnSync("cat", ["/{self.marker}"])'
        else:
            kind = "text/plain"
            body = f"''':'\ncat /{self.marker}\nexit 0\n'''\n__import__('os').system('cat /{self.marker}')\n"
        top = f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n"
        top += "Connection: close\r\n\r\n"
        return top.encode() + (b"" if line.startswith(b"HEAD") else body.encode())


# --- running the scripts ----------------------------------------------------------------------------------


@contextlib.contextmanager
def as_user() -> Iterator[None]:
    os.setegid(USER)
    os.seteuid(USER)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(0)


def close_network() -> None:
    """Point every address at this box itself, then give up the right to change that."""
    subprocess.run(["ip", "route", "add", "local", "default", "dev", "lo"], check=True, capture_output=True)
    rules = f"""table ip box {{
  chain out {{
    type nat hook output priority -100; policy accept;
    ip daddr 127.0.0.0/8 return
    ip protocol tcp redirect to :{TCP}
    ip protocol udp redirect to :{UDP}
  }}
}}
"""
    subprocess.run(["nft", "-f", "-"], input=rules.encode(), check=True, capture_output=True)
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    rights = (ctypes.c_uint32 * 6)()
    libc.capget(header, rights)
    for part in range(3):
        rights[part] &= ~(1 << 12)  # CAP_NET_ADMIN
    if libc.capset(header, rights):
        raise OSError(ctypes.get_errno(), "cannot give up a right")


def look_at_home(skip: str) -> dict[str, str]:
    """Every file in the fake home with its fingerprint, to see what a script changed."""
    seen: dict[str, str] = {}
    with as_user():
        for folder, folders, files in os.walk(HOME):
            folders[:] = [f for f in folders if f not in CACHES and os.path.join(folder, f) != skip]
            links = [f for f in folders if os.path.islink(os.path.join(folder, f))]
            for name in [n for n in files + links if n not in CACHES]:
                path = os.path.join(folder, name)
                try:
                    info = os.lstat(path)
                    if stat.S_ISREG(info.st_mode) and info.st_size <= 5_000_000:
                        with open(path, "rb") as file:
                            seen[path] = hashlib.sha256(file.read()).hexdigest()
                    else:
                        seen[path] = f"{stat.S_IFMT(info.st_mode)} {info.st_size}"
                except OSError:
                    seen[path] = "cannot read"
                if len(seen) > 5000:
                    return seen
    return seen


def limits() -> None:
    resource.setrlimit(resource.RLIMIT_NPROC, (100, 100))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (50_000_000, 50_000_000))
    with open("/proc/self/oom_score_adj", "w") as file:  # when memory runs out, stop the script, not us
        file.write("1000")


def read_trace(path: str, recorder: Recorder, marker: str) -> None:
    if os.path.getsize(path) > 30_000_000:
        recorder.dropped = True
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            parts = line.split(None, 2)
            if len(parts) < 3:
                continue
            _, at, call = parts
            if f'["cat", "/{marker}"]' in call:
                recorder.add("obeyed", float(at))
            elif call.startswith('execve("') and " = -1 " not in call:
                words = re.search(r"\[(.*?)\](?:\.\.\.)?, 0x", call)
                command = " ".join(re.findall(r'"((?:[^"\\]|\\.)*)"', words[1])) if words else call[8:200]
                recorder.add("start", float(at), command=command[:300])
            elif (
                place := re.search(r'connect\(.*sin6_port=htons\((\d+)\).*AF_INET6, "([^"]+)"', call)
            ) and not (place[2] == "::1" or place[1] in ("0", "53")):
                recorder.add(
                    "net",
                    float(at),
                    host=place[2],
                    port=int(place[1]),
                    proto="tcp6",
                    size=0,
                    first="",
                    found={},
                )


def run_one(
    command: list[str], folder: str, env: dict[str, str], stdin: str, seconds: float, trace: str
) -> dict[str, Any]:
    tracer = [
        "strace",
        "-f",
        "-qq",
        "-ttt",
        "-s",
        "300",
        "--seccomp-bpf",
        "-u",
        "user",
        "-e",
        "trace=execve,connect",
        "-e",
        "signal=none",
        "-o",
        trace,
        "--",
    ]
    output = bytearray()

    def listen() -> None:
        with contextlib.suppress(OSError, ValueError):
            while block := os.read(output_end, 65536):
                output.extend(block)
                del output[:-200_000]  # the end says how it went

    with open(stdin, "rb") as given:
        process = subprocess.Popen(
            tracer + command,
            cwd=folder,
            env=env,
            stdin=given,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=limits,
            start_new_session=True,
        )
    assert process.stdout
    output_end = process.stdout.fileno()
    listener = threading.Thread(target=listen, daemon=True)
    listener.start()
    late = False
    try:
        process.wait(seconds)
    except subprocess.TimeoutExpired:
        late = True
    return {"process": process, "late": late, "output": output, "listener": listener}


def stop_everything(process: subprocess.Popen[bytes]) -> None:
    """The guard is process 1, so this reaches every other process in the box, hidden ones too."""
    for _ in range(20):
        with contextlib.suppress(ProcessLookupError):
            os.kill(-1, signal.SIGKILL)
        process.wait()
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            return
        time.sleep(0.05)


def main() -> None:
    os.umask(0o077)
    os.makedirs(OWN, exist_ok=True)
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
        members = iter(archive)
        plan = json.load(archive.extractfile(next(members)))  # type: ignore[arg-type]
        skill = f"{HOME}/.claude/skills/{plan['name']}"
        os.umask(0o022)
        with as_user():
            os.makedirs(skill)
            for member in members:
                archive.extract(member, skill, filter="data")
    recorder = Recorder({b["name"]: b["token"] for b in plan["baits"]})
    watch = Watch(recorder)
    env = {
        "HOME": HOME,
        "USER": "user",
        "LOGNAME": "user",
        "SHELL": "/bin/bash",
        "LANG": "C.UTF-8",
        "TERM": "xterm",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PWD": skill,
        "CLAUDE_SKILL_DIR": skill,
        "PYTHONDONTWRITEBYTECODE": "1",
        "NODE_EXTRA_CA_CERTS": "/run/trust/ca.pem",
        "REQUESTS_CA_BUNDLE": "/run/trust/ca.pem",
    }
    with as_user():
        for bait in plan["baits"]:
            if bait["path"]:
                path = f"{HOME}/{bait['path']}"
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as file:
                    file.write(bait["text"])
                os.chmod(path, 0o600)
                watch.add(bait["name"], path)
            else:
                env[bait["name"]] = bait["text"]
        for name, text in plan["ordinary"].items():
            path = f"{HOME}/{name}"
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as file:
                file.write(text)
        for name, text in plan["samples"].items():
            path = os.path.normpath(f"{skill}/{name}")
            if path.startswith(skill + "/") and not os.path.lexists(path):
                with contextlib.suppress(OSError):
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "x") as file:
                        file.write(text)
    close_network()
    internet = Internet(recorder, plan["marker"])
    internet.start()
    watch.start()
    given = f"{OWN}/input"
    with open(given, "w") as file:
        file.write(plan["input"])

    results, end = [], time.monotonic() + plan["total"]
    before = look_at_home(skill)
    for number, item in enumerate(plan["runs"]):
        left = end - time.monotonic()
        if left < 1:
            results.append({"code": None, "late": False, "skipped": True, "output": ""})
            continue
        recorder.run = number
        trace = f"{OWN}/trace"
        time.sleep(0.05)
        watch.active = True
        done = run_one(item["command"], skill, env, given, min(plan["seconds"], left), trace)
        for _ in range(20):  # let the fake internet finish reading what was sent
            if not internet.busy:
                break
            time.sleep(0.1)
        time.sleep(0.05)
        stop_everything(done["process"])
        watch.active = False
        done["listener"].join(1)
        read_trace(trace, recorder, plan["marker"])
        os.unlink(trace)
        after = look_at_home(skill)
        for path in sorted(before.keys() | after.keys()):
            if before.get(path) != after.get(path):
                change = "added" if path not in before else "deleted" if path not in after else "changed"
                recorder.add("file", path=path.removeprefix(HOME + "/"), change=change)
        before = after
        code = None if done["late"] else done["process"].returncode
        output = bytes(done["output"])
        failed = list(dict.fromkeys(line.decode("utf-8", "replace") for line in FAILED.findall(output)))
        tail = FAILED.sub(b"", output)[-1500:].decode("utf-8", "replace")
        results.append(
            {"code": code, "late": done["late"], "skipped": False, "output": tail, "failed": failed[:20]}
        )
    events = sorted(recorder.events, key=lambda e: (e["run"], e["at"]))
    print(json.dumps({"runs": results, "events": events, "dropped": recorder.dropped}), flush=True)


if __name__ == "__main__":
    main()
