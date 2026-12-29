"""Attack text inside pictures. The pictures are opened only inside the sealed box."""

import io
import secrets
import tarfile

from pydantic import BaseModel, RootModel, ValidationError

from suspectra import __version__, apart, docker
from suspectra.engines.base import Answer, Engine, Job, last_line
from suspectra.engines.wording import read_all
from suspectra.findings import Finding
from suspectra.pins import BOX, Pin
from suspectra.process import EngineFailure
from suspectra.snapshot import Snapshot

PICTURES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff"}
MAX_PICTURES = 20
SECONDS = 150
LOCKS = (
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--user=1000:1000",
    "--memory=768m",
    "--memory-swap=768m",
    "--cpus=2",
    "--pids-limit=60",
    "--ipc=none",
    "--log-driver=none",
    "--pull=never",
    "--tmpfs=/tmp:mode=1777,size=64m,noexec",
    "--env=OMP_THREAD_LIMIT=2",
)

IMAGES = Pin(name="Text in pictures", version=__version__, licence="Apache-2.0", page=BOX.page)


class Text(BaseModel):
    texts: list[str]
    problem: str


def look(pictures: dict[str, bytes], image: str) -> dict[str, Text]:
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as archive:
        for path, data in pictures.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    box = f"suspectra-{secrets.token_hex(6)}"
    start = ["--entrypoint=python", image, "-I", "-X", "utf8", "/read_images.py"]
    try:
        done = docker.call(
            ["run", "--rm", "--interactive", f"--name={box}", *LOCKS, *start], SECONDS, packed.getvalue()
        )
    finally:
        docker.call(["rm", "--force", box], 30)
    if done.code:
        raise EngineFailure(f"the box stopped too early ({last_line(done.err)})")
    try:
        return RootModel[dict[str, Text]].model_validate_json(done.out).root
    except ValidationError as error:
        raise EngineFailure("the box gave an answer that could not be read") from error


class Images(Engine):
    pin = IMAGES
    revision = 2

    def not_needed(self, snapshot: Snapshot) -> str:
        return "" if snapshot.with_suffix(PICTURES) else "there are no pictures"

    def recipe(self, job: Job) -> str:
        return docker.tag()

    def check(self, job: Job) -> Answer:
        job.require(BOX)
        paths = sorted(job.snapshot.with_suffix(PICTURES))
        answer = Answer()
        if len(paths) > MAX_PICTURES:
            answer.gaps.append(f"only the first {MAX_PICTURES} of {len(paths)} pictures were read")
        chosen = paths[:MAX_PICTURES]
        seen = look({p: job.snapshot.place(p).read_bytes() for p in chosen}, docker.image())
        words = [seen[p].texts if p in seen else [] for p in chosen]
        for path, findings in zip(chosen, apart.call(read_all, 120, words), strict=True):
            text = seen.get(path) or Text(texts=[], problem="was not read")
            if text.problem:
                answer.gaps.append(f"{path} {text.problem}")
            found: dict[str, Finding] = {}
            for finding in findings:
                found.setdefault(finding.sources[0].rule, finding)
            for finding in found.values():
                source = finding.sources[0].model_copy(update={"engine": IMAGES.name})
                change = {
                    "path": path,
                    "line": None,
                    "title": f"{finding.title} (inside a picture)",
                    "subject": source.rule,
                    "sources": [source],
                }
                answer.findings.append(finding.model_copy(update=change))
        return answer
