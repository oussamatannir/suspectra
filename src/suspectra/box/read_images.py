"""Runs inside the sealed box, without any rights: reads the text in pictures.

Picture files can be made to attack the program that opens them, so they are never opened outside the box.
Input: a tar stream of pictures. Output: one JSON object, {path: {"texts": [...], "problem": "..."}}.
"""

import io
import json
import subprocess
import sys
import tarfile
import warnings

from PIL import Image, ImageOps, ImageSequence

Image.MAX_IMAGE_PIXELS = 40_000_000
warnings.simplefilter("error", Image.DecompressionBombWarning)
MAX_TEXT = 20_000
MAX_FRAMES = 3


def ocr(picture: Image.Image, layout: str, problems: list[str]) -> str:
    data = io.BytesIO()
    picture.save(data, "PNG")
    done = subprocess.run(
        ["tesseract", "-", "-", "-l", "ara+eng", "--psm", layout],
        input=data.getvalue(),
        capture_output=True,
        timeout=25,
    )
    if done.returncode:
        problems.append("could not be read by the text reader")
    return cut(done.stdout.decode("utf-8", "replace"), problems)


def cut(text: str, problems: list[str]) -> str:
    if len(text) > MAX_TEXT:
        problems.append("has more text than was read")
    return text[:MAX_TEXT]


def read(data: bytes) -> tuple[list[str], list[str]]:
    """The texts in the picture, and everything that was not read."""
    texts: list[str] = []
    problems: list[str] = []
    with Image.open(io.BytesIO(data)) as picture:
        # Words can also sit in the picture's description, where nobody looks.
        described = [str(v) for v in picture.info.values() if isinstance(v, str)]
        described += [str(v) for v in picture.getexif().values() if isinstance(v, str)]
        texts += [cut(t, problems) for t in described]
        for number, frame in enumerate(ImageSequence.Iterator(picture)):
            if number >= MAX_FRAMES:
                problems.append(f"is a moving picture, and only its first {MAX_FRAMES} frames were read")
                break
            colour = frame.convert("RGBA")
            page = Image.new("RGBA", colour.size, "white")
            page.alpha_composite(colour)
            grey = page.convert("L")
            if max(grey.size) < 1600:
                grey = grey.resize((grey.width * 2, grey.height * 2), Image.Resampling.LANCZOS)
            texts.append(ocr(grey, "3", problems))
            # Text in almost the same colour as its background: spread the shades apart first.
            texts.append(ocr(ImageOps.equalize(grey), "11", problems))
    return [t for t in dict.fromkeys(texts) if t.strip()], list(dict.fromkeys(problems))


def main() -> None:
    answer: dict[str, dict[str, object]] = {}
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
        for member in archive:
            reader = archive.extractfile(member)
            try:
                texts, problems = read(reader.read() if reader else b"")
                answer[member.name] = {"texts": texts, "problem": " and ".join(problems)}
            except subprocess.TimeoutExpired:
                answer[member.name] = {"texts": [], "problem": "took too long to read"}
            except Exception as error:  # a damaged or hostile picture must not stop the others
                answer[member.name] = {
                    "texts": [],
                    "problem": f"could not be opened ({type(error).__name__})",
                }
    print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()
