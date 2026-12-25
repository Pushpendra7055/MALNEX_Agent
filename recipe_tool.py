"""Run decode recipes against a case (static; the engine runs them, nothing from the sample is executed).

    python -I recipe_tool.py ops                                       every operation and its arguments
    python -I recipe_tool.py run <case sha256 or prefix> <recipe.json> [--no-save]
    python -I recipe_tool.py merge <case>                              put saved recipe layers back into layers.json
    python -I recipe_tool.py annotate <case> [--apply] [--patch]       local decode results as Ghidra comments
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import ROOT  # noqa: E402
from engine.unpack import recipe_runner  # noqa: E402


def find_case(text: str) -> Path:
    if not re.fullmatch(r"[0-9a-fA-F]{6,64}", text):
        raise SystemExit("give a case SHA-256 (or a prefix of at least 6 digits)")
    found = [item for item in (ROOT / "cases").glob(text.lower() + "*") if (item / "sample.bin").is_file()]
    if len(found) != 1:
        raise SystemExit("{0} cases match {1}".format(len(found), text))
    return found[0]


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="malnex recipe runner")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("ops")
    item = sub.add_parser("run")
    item.add_argument("case")
    item.add_argument("recipe")
    item.add_argument("--no-save", action="store_true")
    sub.add_parser("merge").add_argument("case")
    item = sub.add_parser("annotate")
    item.add_argument("case")
    item.add_argument("--apply", action="store_true", help="write them into the case's saved Ghidra project")
    item.add_argument("--patch", action="store_true", help="with --apply: also apply the listed byte patches")
    args = parser.parse_args()
    if args.command == "ops":
        result = recipe_runner.describe_ops()
    elif args.command == "run":
        result = recipe_runner.run(find_case(args.case), Path(args.recipe).read_text(encoding="utf-8-sig"), not args.no_save)
    elif args.command == "merge":
        result = {"added": recipe_runner.merge(find_case(args.case))}
    else:
        from engine.config import load_config
        from engine.deobf import annotations

        config, case = load_config(), find_case(args.case)
        built = annotations.from_case(config, case)
        result = {"file": str(case / "annotations.json"), "counts": built["counts"], "notes": built["notes"]}
        if args.apply:
            result["applied"] = annotations.apply(config, case, patch=args.patch)
    print(json.dumps(result, indent=1, ensure_ascii=False))
    return 0 if not isinstance(result, dict) or result.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())