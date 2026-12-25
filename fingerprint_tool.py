"""malnex function-fingerprint CLI (design §7). Files are only read.

    python -I fingerprint_tool.py add <case> --family F --tier T    add / relabel a case (cases\\<sha256>)
    python -I fingerprint_tool.py background <case or x64 PE> ...   code that must not count as family code
    python -I fingerprint_tool.py match <case> [--leave-out]        families sharing author functions
    python -I fingerprint_tool.py remove <sha256>
    python -I fingerprint_tool.py list
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import ROOT  # noqa: E402
from engine.config import load_config  # noqa: E402
from engine.fingerprint import features, match, store  # noqa: E402
from engine.ghidra import runner  # noqa: E402
from engine.intake.hashing import file_hashes  # noqa: E402


def find_case(text: str) -> Path:
    found = [item for item in (ROOT / "cases").glob(text.lower() + "*") if (item / "sample.bin").is_file()]
    if not re.fullmatch(r"[0-9a-fA-F]{6,64}", text) or len(found) != 1:
        raise SystemExit("{0} cases match {1}".format(len(found), text))
    return found[0]


def triage_of(case: Path):
    from engine.analysis import local_triage
    from ida_ai_malware_analyst_plugin.analysis import rule_pack

    raw = runner.cached(case)
    if raw is None:
        raise SystemExit("no overview in {0}: run run_triage.py first".format(case))
    return local_triage.run(raw, case / "sample.bin", rule_pack.RulePackScan((), "", ()))


def add_case(database: store.FeatureStore, case: Path, family: str, tier: str) -> int:
    sample = case / "sample.bin"
    kind, functions = match.collect(triage_of(case), sample)
    hashes = file_hashes(sample)
    return database.add_sample(case.name, family, tier, functions, label=case.name[:12], kind=kind,
                               body_sha256=hashes["sha256_no_overlay"], imphash=hashes["imphash"], tlsh=hashes["tlsh"])


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="malnex function fingerprints")
    parser.add_argument("--db", help="another database file (default familydb\\features.sqlite)")
    sub = parser.add_subparsers(dest="command", required=True)
    item = sub.add_parser("add")
    item.add_argument("case")
    item.add_argument("--family", required=True)
    item.add_argument("--tier", required=True)
    item = sub.add_parser("background")
    item.add_argument("items", nargs="+")
    item = sub.add_parser("match")
    item.add_argument("case")
    item.add_argument("--leave-out", action="store_true", help="ignore the sample's own database entry")
    item = sub.add_parser("remove")
    item.add_argument("sha256")
    sub.add_parser("list")
    args = parser.parse_args()
    database = store.FeatureStore(args.db)

    if args.command == "add":
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,40}", args.family) or args.family == store.BACKGROUND:
            raise SystemExit("invalid family name")
        case = find_case(args.case)
        print("{0}: {1} functions stored as {2}/{3}".format(case.name[:12], add_case(database, case, args.family, args.tier),
                                                            args.family, args.tier))
    elif args.command == "background":
        for text in args.items:
            path = Path(text)
            if path.is_file():
                functions = features.pdata(path)
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                database.add_sample(digest, store.BACKGROUND, "clean", functions, label=path.name)
                print("{0}: {1} background functions".format(path.name, len(functions)))
            else:
                case = find_case(text)
                known = {entry["sha256"]: entry["family"] for entry in database.samples()}
                if known.get(case.name, store.BACKGROUND) != store.BACKGROUND:
                    raise SystemExit("{0} is a sample of family {1}".format(case.name[:12], known[case.name]))
                print("{0}: {1} background functions".format(case.name[:12], add_case(database, case, store.BACKGROUND, "unrelated")))
    elif args.command == "match":
        case = find_case(args.case)
        config = load_config()
        if args.db:
            config["fingerprint"] = dict(config.get("fingerprint", {}), database=args.db)
        result = match.match(config, triage_of(case), case / "sample.bin", (case.name,) if args.leave_out else ())
        result["findings"] = [vars(finding) for finding in result["findings"]]
        print(json.dumps(result, indent=1, ensure_ascii=False))
    elif args.command == "remove":
        print("removed" if database.remove_sample(args.sha256.lower()) else "not in the database")
    else:
        for entry in database.samples():
            print("{family:<12} {tier:<10} {kind:<7} {functions:>5} functions  {sha} {label}".format(sha=entry["sha256"][:16], **entry))
    return 0


if __name__ == "__main__":
    sys.exit(main())
