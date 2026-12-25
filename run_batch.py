"""malnex batch CLI: static triage of many samples, one process each. Nothing is executed.

    python -I run_batch.py <file | folder | @list.txt> [...] [--recursive] [--workers N] [--timeout S] [--rescan]

One JSON line per sample as it finishes, then the summary (reports\\batch-<time>.json and .md).
Exit code 1 when any sample failed.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import ROOT, batch  # noqa: E402


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="malnex batch triage")
    parser.add_argument("inputs", nargs="+")
    parser.add_argument("--recursive", action="store_true")
    parser.add_argument("--workers", type=int, default=batch.default_workers())
    parser.add_argument("--timeout", type=float, default=batch.DEFAULT_TIMEOUT)
    parser.add_argument("--rescan", action="store_true")
    parser.add_argument("--out", default=str(ROOT / "reports"))
    args = parser.parse_args()
    samples = batch.collect(args.inputs, args.recursive)
    if not samples:
        print(json.dumps({"error": "no files found"}))
        return 1
    keys = ("sample", "final", "classification", "subtype", "confidence", "needs_review", "error", "case", "seconds")

    def show(item) -> None:
        print(json.dumps({key: item[key] for key in keys if item.get(key) not in (None, "")}, ensure_ascii=False), flush=True)

    results = batch.run(samples, args.workers, args.timeout, ["--rescan"] if args.rescan else [], show)
    print(json.dumps(batch.write_summary(results, Path(args.out))), flush=True)
    return 1 if any(item.get("error") for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())