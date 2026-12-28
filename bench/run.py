"""Run Suspectra over the labelled corpus and write the measured scoreboard.

Usage: python bench/run.py [--out bench]. Needs the real engines installed and Docker running, since the
scoreboard measures the whole tool, the sealed box included. It writes results.json and SCOREBOARD.md.
The numbers are published exactly as measured; misses and false alarms are kept, not hidden.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from datetime import date
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(_ROOT), str(_ROOT / "src")]

from bench.corpus import materialise  # noqa: E402
from bench.score import markdown, score_one, summarise  # noqa: E402
from suspectra import runner  # noqa: E402
from suspectra.cache import Cache  # noqa: E402


def scan(folder: Path) -> dict:
    data = runner.scan(folder, "skill", cache=Cache(enabled=False)).model_dump(mode="json")
    return {"findings": data["findings"], "complete": data["complete"]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(Path(__file__).parent))
    parser.add_argument("--jobs", type=int, default=2, help="samples scanned at the same time")
    args = parser.parse_args()
    out = Path(args.out)

    with tempfile.TemporaryDirectory(prefix="suspectra-bench-") as work:
        folder = Path(work)
        samples = materialise(folder)
        rows = []
        pool = ProcessPoolExecutor(args.jobs)
        reports = pool.map(scan, [folder / name for name in samples])
        for (name, sample), report in zip(samples.items(), reports, strict=True):
            label = {
                "name": name,
                "malicious": sample.malicious,
                "classes": list(sample.classes),
                "final": sample.final,
            }
            row = score_one(report, label)
            rows.append(row)
            mark = (
                "✓caught"
                if (sample.malicious and row.caught)
                else ("✗MISS" if sample.malicious else ("!FALSE" if row.false_alarm else "clean"))
            )
            part = "" if row.complete else "  (not everything checked)"
            print(f"  {name:16} {mark:8} {', '.join(row.engines) or '-'}{part}", flush=True)

        pool.shutdown()

    summary = summarise(rows)
    (out / "results.json").write_text(
        json.dumps({"summary": summary, "rows": [r.__dict__ for r in rows]}, indent=2),
        "utf-8",
        newline="\n",
    )
    (out / "SCOREBOARD.md").write_text(
        markdown(rows, summary, date.today().isoformat()), "utf-8", newline="\n"
    )
    caught = f"{summary['caught']}/{summary['malicious']}"
    fa = f"{len(summary['false_alarms'])}/{summary['benign']}"
    print(f"\nCaught {caught}, false alarms {fa}.")
    print(f"Wrote {out / 'SCOREBOARD.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
