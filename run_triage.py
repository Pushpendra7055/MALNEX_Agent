"""malnex CLI: static triage of one or more files (PE, .NET, script, document, archive). No AI unless ai.enabled.

    python -I run_triage.py <sample> [<sample> ...] [--rescan]

-I keeps the current folder off sys.path; this script adds only its own folder.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import pipeline  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="malnex static triage")
    parser.add_argument("samples", nargs="+")
    parser.add_argument("--rescan", action="store_true", help="re-run the Ghidra export for an existing case")
    parser.add_argument("--fresh", action="store_true",
                        help="analyse again even when nothing changed (keeps the Ghidra export); without it an "
                             "unchanged case is shown from the last run")
    parser.add_argument("--ai", action="store_true",
                        help="after the local verdict, run the AI investigation when a trigger holds (needs ai.enabled)")
    parser.add_argument("--emulate-unpack", action="store_true",
                        help="the analyst confirms these samples for an emulated unpack of a known packer's stub "
                             "(Speakeasy, stopped at the OEP, behind the isolation gate) [EMULATED]")
    parser.add_argument("--analyse-stub", action="store_true",
                        help="analyse a packed sample's stub in full (Ghidra) instead of waiting for its unpack: "
                             "the AI recipe turn reads that code to write a static decode recipe")
    args = parser.parse_args()
    pipeline.AI_AFTER_TRIAGE = args.ai
    if args.analyse_stub:
        from engine.intake.hashing import file_hashes

        pipeline.ANALYSE_STUB.update(file_hashes(Path(item))["sha256"] for item in args.samples if Path(item).is_file())
    if args.emulate_unpack:
        from engine.intake.hashing import file_hashes

        pipeline.EMULATE_CONFIRMED.update(file_hashes(Path(item))["sha256"] for item in args.samples if Path(item).is_file())
    status = 0
    for sample in args.samples:
        path = Path(sample)
        if not path.is_file():
            print(json.dumps({"sample": sample, "error": "not a file"}), flush=True)
            status = 1
            continue
        try:
            result = pipeline.run(path, rescan=args.rescan, fresh=args.fresh)
        except Exception as exc:  # report and continue with the next sample
            print(json.dumps({"sample": sample, "error": "{0}: {1}".format(type(exc).__name__, exc)}), flush=True)
            status = 1
            continue
        verdict = result.get("verdict") or {}
        print(json.dumps({"sample": sample, "case": result["case"], "route": result["route"],
                          "final": verdict.get("final"), "reason": verdict.get("reason"),
                          "next_step": verdict.get("next_step"), "warnings": verdict.get("warnings"),
                          "needs_review": verdict.get("needs_review"),
                          "classification": verdict.get("classification"), "subtype": verdict.get("subtype"),
                          "score": verdict.get("score"), "confidence": verdict.get("confidence"),
                          "timings": result.get("timings"), "reused": bool(result.get("reused"))}), flush=True)
    return status


if __name__ == "__main__":
    sys.exit(main())
