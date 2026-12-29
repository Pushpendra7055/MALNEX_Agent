"""Learned knowledge: detection rules and decode recipes saved as data after an investigation (static only).

    python -I knowledge_tool.py list [rules|recipes]
    python -I knowledge_tool.py add rules|recipes <entry.json> --case <sha256 or prefix> [--case ...] [--author ai:claude-code]
    python -I knowledge_tool.py verify <id>          own case(s) must hit, no CLEAN case may hit
    python -I knowledge_tool.py activate <id>        the analyst's approval: only a verified, unchanged entry
    python -I knowledge_tool.py retire <id>
    python -I knowledge_tool.py test <id> <case>     what the entry does on one case (any status)

Entries are pending until verified and activated; only active entries run in the pipeline (engine.knowledge).
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import ROOT, knowledge  # noqa: E402

_RULE_KEYS = {"strings", "imports", "dotnet", "api_chain"}


def _case(text: str) -> Path:
    found = [item for item in (ROOT / "cases").glob(text.lower() + "*") if (item / "sample.bin").is_file()]
    if len(text) < 6 or len(found) != 1:
        raise SystemExit("{0} cases match {1!r} (give a SHA-256 or a prefix of at least 6 digits)".format(len(found), text))
    return found[0]


def _find(entry_id: str) -> Tuple[str, Path, Dict[str, Any]]:
    for kind in knowledge.KINDS:
        path = knowledge.folder(kind) / "{0}.json".format(entry_id)
        if path.is_file():
            return kind, path, json.loads(path.read_text(encoding="utf-8"))
    raise SystemExit("no entry {0!r}".format(entry_id))


def _digest(entry: Dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k not in ("status", "verified", "provenance")}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def _check_shape(kind: str, entry: Dict[str, Any]) -> str:
    if not knowledge.ID.match(str(entry.get("id", ""))):
        return "id must be 3-64 characters of a-z 0-9 _ . -"
    if kind == "rules":
        spec = entry.get("match")
        if not isinstance(spec, dict) or not spec or set(spec) - _RULE_KEYS:
            return "match needs one or more of: " + ", ".join(sorted(_RULE_KEYS))
        finding = entry.get("finding") or {}
        if not finding.get("description") or not isinstance(finding.get("weight", 10), int):
            return "finding needs a description and an integer weight"
    else:
        if not isinstance(entry.get("detector"), dict) or not entry.get("ops"):
            return "a recipe needs detector and ops"
        from ida_ai_malware_analyst_plugin.analysis import recipes

        try:
            recipes.parse_recipe({"name": entry["id"], "ops": entry["ops"],
                                  "source": {"kind": "address", "address": 1 << 62, "size": 16}})
        except recipes.RecipeError as exc:
            return "bad ops: {0}".format(exc)
    return ""


def _hits(kind: str, entry: Dict[str, Any], case: Path) -> Tuple[bool, str]:
    if kind == "rules":
        from engine.knowledge import rules

        ok, evidence = rules.match(entry, rules.CaseView(case))
        return ok, "; ".join(evidence[:4])
    from engine.knowledge import recipes

    data = (case / "sample.bin").read_bytes()
    where = [str(x) for x in (entry.get("detector") or {}).get("where") or ("file", "layers", "resources", "children")]
    for source, blob in recipes._blobs(case, data, where):
        output, reason = recipes.run_one(entry, blob)
        if output is not None:
            return True, "{0}: {1}, {2} bytes".format(source, reason, len(output))
    return False, "no output"


def verify(entry_id: str) -> int:
    kind, path, entry = _find(entry_id)
    problem = _check_shape(kind, entry)
    if problem:
        print("FAIL shape:", problem)
        return 1
    own = [_case(sha) for sha in (entry.get("provenance") or {}).get("cases") or ()]
    if not own:
        print("FAIL: provenance.cases is empty (the case(s) the entry was learned from)")
        return 1
    own_hits = 0
    for case in own:
        ok, detail = _hits(kind, entry, case)
        own_hits += ok
        print("{0} own case {1}: {2}".format("ok  " if ok else "MISS", case.name[:12], detail))
    benign = [case for case in knowledge.benign_cases() if case not in own]
    wrong: List[str] = []
    for case in benign:
        try:
            ok, _detail = _hits(kind, entry, case)
        except Exception:
            ok = False
        if ok:
            wrong.append(case.name[:12])
    print("{0} benign cases: {1} checked, {2} hit{3}".format("ok  " if not wrong else "FAIL", len(benign), len(wrong),
                                                             (": " + ", ".join(wrong[:10])) if wrong else ""))
    passed = own_hits == len(own) and not wrong and len(benign) > 0
    if not benign:
        print("FAIL: no CLEAN case to check against: triage some clean files first (malnex batch C:\\Windows\\System32\\...)")
    entry["verified"] = {"date": _dt.date.today().isoformat(), "ok": passed, "own_hits": own_hits, "own_total": len(own),
                         "benign_checked": len(benign), "benign_hits": wrong[:20], "digest": _digest(entry)}
    knowledge.save(kind, entry)
    print("VERIFIED" if passed else "NOT VERIFIED", "- status stays", entry.get("status"))
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    item = sub.add_parser("list")
    item.add_argument("kind", nargs="?", choices=knowledge.KINDS)
    item = sub.add_parser("add")
    item.add_argument("kind", choices=knowledge.KINDS)
    item.add_argument("file")
    item.add_argument("--case", action="append", required=True)
    item.add_argument("--author", default="ai")
    for name in ("verify", "activate", "retire"):
        sub.add_parser(name).add_argument("id")
    item = sub.add_parser("test")
    item.add_argument("id")
    item.add_argument("case")
    args = parser.parse_args()

    if args.command == "list":
        for kind in ([args.kind] if args.kind else knowledge.KINDS):
            for _path, entry in knowledge.entries(kind, status=None):
                ver = entry.get("verified") or {}
                print("{0:8} {1:8} {2:40} {3}".format(kind, entry.get("status", "?"), entry.get("id", "?"),
                                                    "verified " + ver.get("date", "") if ver.get("ok") else "not verified"))
        return 0
    if args.command == "add":
        entry = json.loads(Path(args.file).read_text(encoding="utf-8-sig"))
        problem = _check_shape(args.kind, entry)
        if problem:
            raise SystemExit("not added: " + problem)
        cases = [_case(text).name for text in args.case]
        entry["status"] = "pending"
        entry["provenance"] = dict(entry.get("provenance") or {}, cases=cases, author=args.author,
                                   created=_dt.date.today().isoformat())
        entry.pop("verified", None)
        print("saved", knowledge.save(args.kind, entry))
        return verify(entry["id"])
    if args.command == "verify":
        return verify(args.id)
    if args.command in ("activate", "retire"):
        kind, _path, entry = _find(args.id)
        if args.command == "activate":
            ver = entry.get("verified") or {}
            if not ver.get("ok") or ver.get("digest") != _digest(entry):
                raise SystemExit("not activated: run verify first (the entry is not verified, or changed since)")
        entry["status"] = "active" if args.command == "activate" else "retired"
        knowledge.save(kind, entry)
        print(args.id, "->", entry["status"])
        return 0
    if args.command == "test":
        kind, _path, entry = _find(args.id)
        ok, detail = _hits(kind, entry, _case(args.case))
        print("HIT" if ok else "no hit", detail)
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
