"""malnex YARA CLI (design §8). Files are only read.

    python -I yara_tool.py build <case-sha256 or prefix>            build / rebuild the case's draft rule
    python -I yara_tool.py refine <case> [--plan plan.json]         no plan: print what the AI may propose from;
                                                                    with a plan: apply it, re-verify, keep or refuse
    python -I yara_tool.py verify <rules.yar> --family F [--tier T] [--no-corpus]
    python -I yara_tool.py promote <case or rule.yar> --family F --tier T [--sample SHA ...] [--approve-new]
    python -I yara_tool.py coverage
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import ROOT  # noqa: E402
from engine.config import load_config  # noqa: E402
from engine.yara import coverage, packs, session, verify  # noqa: E402


def show(value) -> None:
    print(json.dumps(value, indent=1, ensure_ascii=False))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="malnex YARA builder and acceptance check")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("build", "refine"):
        item = sub.add_parser(name)
        item.add_argument("case")
        if name == "refine":
            item.add_argument("--plan")
    item = sub.add_parser("verify")
    item.add_argument("rules")
    item.add_argument("--family", required=True)
    item.add_argument("--tier", default="")
    item.add_argument("--no-corpus", action="store_true")
    item = sub.add_parser("promote")
    item.add_argument("source")
    item.add_argument("--family", required=True)
    item.add_argument("--tier", required=True)
    item.add_argument("--sample", action="append", default=[])
    item.add_argument("--note", default="")
    item.add_argument("--approve-new", action="store_true")
    sub.add_parser("coverage")
    args = parser.parse_args()
    config = load_config()

    if args.command == "build":
        summary = session.build_case(config, session.find_case(args.case))
        show(summary)
        return 0 if summary["file"] else 1
    if args.command == "refine":
        case = session.find_case(args.case)
        if not args.plan:
            show(session.payload(config, case))
            return 0
        summary = session.refine_case(config, case, Path(args.plan).read_text(encoding="utf-8-sig"))
        show(summary)
        return 0 if summary.get("refinement") == "applied" else 1
    if args.command == "verify":
        path = Path(args.rules).resolve()
        found = verify.check_text(config, path.read_text(encoding="utf-8-sig"), ROOT / "families" / args.family, args.tier,
                                  replacing=[path], corpus=not args.no_corpus)
        show([item.to_dict() for item in found])
        return 0 if all(item.accepted for item in found) else 1
    if args.command == "promote":
        path = Path(args.source)
        samples = list(args.sample)
        if not path.is_file():
            case = session.find_case(args.source)
            drafts = sorted((case / "yara").glob("*.yar"))
            if not drafts:
                print("no verified draft in {0}: run build first".format(case / "yara"))
                return 1
            path = drafts[0]
            samples = samples or [case.name]
        saved, checks, message = packs.promote(config, path.read_text(encoding="utf-8-sig"), args.family, args.tier,
                                               samples, args.note, args.approve_new)
        show({"saved": saved, "message": message, "checks": checks})
        return 0 if saved else 1
    out, matrix = coverage.write(config)
    show({"file": str(out), "samples": len(matrix["rows"]), "rules": len(matrix["rules"]), "gaps": matrix["gaps"]})
    return 0


if __name__ == "__main__":
    sys.exit(main())