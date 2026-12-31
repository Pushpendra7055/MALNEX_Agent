"""Unpack a packed case and triage what comes out.

    python -I unpack_tool.py status <case>          packer, what was tried, and what may run here (the gate)
    python -I unpack_tool.py upx <case>             static: upx -d on a copy (also runs inside every triage)
    python -I unpack_tool.py dynamic <case> --confirm <sha256> --snapshot-taken
                                                    [DYNAMIC] mal_unpack: RUNS THE SAMPLE, isolated VM only
    python -I unpack_tool.py emulate <case> --confirm <sha256>
                                                    [EMULATED] Speakeasy module emulation, same gate without the run
    python -I unpack_tool.py retriage <case>        triage the sample again so new unpacked images become child cases

Static unpacks need nothing. A custom packer is unpacked with a recipe (recipe_tool.py, skill "unpack"). mal_unpack and
emulation start only when config\\pipeline.json has emulation.enabled (and dynamic.enabled for mal_unpack), the host passes
the isolation check, and the analyst confirms this sample by its full SHA-256 (and, for mal_unpack, a VM snapshot).
After upx / dynamic, the sample is triaged again by default (--no-retriage to skip).
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import ROOT  # noqa: E402
from engine.config import load_config  # noqa: E402
from engine.yara.session import find_case  # noqa: E402


def show(value) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def _read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def retriage(case: Path) -> dict:
    """run_triage.py on the case's own copy: the pipeline plans unpacked images as child cases."""
    done = subprocess.run([sys.executable, "-I", str(ROOT / "run_triage.py"), str(case / "sample.bin"), "--fresh"],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace")
    verdict = _read(case / "verdict.json")
    children = [{key: item.get(key) for key in ("sha256", "how", "via", "classification", "subtype", "confidence")}
                for item in verdict.get("children") or []]
    return {"exit": done.returncode, "final": verdict.get("final") or verdict.get("classification"),
            "subtype": verdict.get("subtype"), "confidence": verdict.get("confidence"), "children": children,
            "error": "" if done.returncode == 0 else (done.stderr or done.stdout).strip()[-400:]}


def status(config: dict, case: Path) -> dict:
    from engine.unpack import gate, static_unpack

    data = (case / "sample.bin").read_bytes()
    facts, verdict = _read(case / "facts.json"), _read(case / "verdict.json")
    packing = facts.get("packing") if isinstance(facts.get("packing"), dict) else {}
    hidden = [note for note in verdict.get("notes") or [] if "not readable" in note or "inconclusive, not clean" in note]
    emulation = gate.check(config, case / "sample.bin").to_dict()
    dynamic = gate.check(config, case / "sample.bin", dynamic=True).to_dict()
    options = []
    if static_unpack.is_upx(data):
        options.append("static: python -I unpack_tool.py upx {0}".format(case.name[:12]))
    options.append("static: a decode recipe for the stub (skill unpack; python -I recipe_tool.py ops)")
    options.append("[DYNAMIC] python -I unpack_tool.py dynamic {0} --confirm <full sha256> --snapshot-taken  (isolated VM)".format(
        case.name[:12]))
    return {
        "case": str(case), "final": verdict.get("final") or verdict.get("classification"), "hidden": hidden,
        "packing": {key: packing.get(key) for key in ("packed_likelihood", "packers", "recommendation") if key in packing},
        "upx_signs": static_unpack.upx_signs(data),
        "unpacked": static_unpack.load_index(case),
        "static_unpack": verdict.get("static_unpack"),
        "children": [{key: item.get(key) for key in ("sha256", "how", "classification", "subtype")}
                     for item in verdict.get("children") or []],
        # the confirmations (sample SHA-256, VM snapshot) are given on the command itself, so they are not listed
        "gate": {name: {"allowed": False, "missing": [item for item in result.get("reasons") or () if "confirmed" not in item]}
                 for name, result in (("emulation", emulation), ("dynamic", dynamic))},
        "options": options,
    }


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="malnex unpacking")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "upx", "dynamic", "emulate", "retriage"):
        item = sub.add_parser(name)
        item.add_argument("case")
        if name in ("upx", "dynamic"):
            item.add_argument("--no-retriage", action="store_true")
        if name in ("dynamic", "emulate"):
            item.add_argument("--confirm", required=True, help="the sample's full SHA-256: the analyst's confirmation")
        if name == "dynamic":
            item.add_argument("--snapshot-taken", action="store_true", help="a revertible VM snapshot was taken")
    args = parser.parse_args()
    config = load_config()
    case = find_case(args.case)

    from engine.unpack import gate, static_unpack

    if args.command == "status":
        show(status(config, case))
        return 0
    if args.command == "retriage":
        show(retriage(case))
        return 0
    if args.command == "upx":
        result = static_unpack.upx(config, case)
        if result.get("status") == "unpacked" and not args.no_retriage:
            result["retriage"] = retriage(case)
        show(result)
        return 0 if result.get("status") == "unpacked" else 1
    try:
        if args.command == "emulate":
            from engine.unpack import emulate

            show(emulate.module(config, case, args.confirm))
            return 0
        from engine.unpack import dynamic

        result = dynamic.run(config, case, args.confirm, snapshot_confirmed=args.snapshot_taken)
    except gate.GateRefused as exc:
        show({"refused": str(exc), "hint": "python -I unpack_tool.py status {0}".format(case.name[:12])})
        return 2
    except ValueError as exc:
        show({"error": str(exc)})
        return 1
    registered = []
    for item in result.get("dumps") or []:
        try:
            data = Path(item["path"]).read_bytes()
        except OSError:
            continue
        from ida_ai_malware_analyst_plugin.analysis import layers as peeler

        if peeler.pe_header(data) is not None:
            registered.append(static_unpack.register(case, data, "dynamic", "mal_unpack dump {0}".format(
                item.get("kind", "")), tag=dynamic.TAG))
    result["unpacked"] = registered
    if registered and not args.no_retriage:
        result["retriage"] = retriage(case)
    result["next"] = "revert the VM snapshot"
    show(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
