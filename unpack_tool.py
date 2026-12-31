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


def retriage(case: Path, extra: tuple = ()) -> dict:
    """run_triage.py --fresh on the case's own copy: every step runs again against today's rules, recipes and learned
    data; only the Ghidra export (the code does not change) and unchanged child cases are reused. The reply says what
    changed against the last analysis."""
    import time

    before = _read(case / "verdict.json")
    old_hits = _hits(case)
    started = time.monotonic()
    print("[retriage] analysing again with the current rules (Ghidra export kept)", file=sys.stderr, flush=True)
    # stderr passes through: the pipeline's [step] lines reach the UI's live status while it runs
    done = subprocess.run([sys.executable, "-I", str(ROOT / "run_triage.py"), str(case / "sample.bin"), "--fresh", *extra],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    verdict = _read(case / "verdict.json")
    try:
        line = json.loads((done.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        line = {}
    new_hits = _hits(case)
    children = [{key: item.get(key) for key in ("sha256", "how", "via", "classification", "subtype", "confidence")}
                for item in verdict.get("children") or []]
    old_children = {item.get("sha256") for item in before.get("children") or []}
    view = lambda value: "{0} {1} ({2}/100)".format(value.get("final") or value.get("classification"),
                                                     value.get("subtype") or "", value.get("score"))
    changes = []
    if before.get("inputs") != verdict.get("inputs"):
        changes.append("rules, learned data or engine changed since the last analysis")
    if before.get("engine_build") != verdict.get("engine_build"):
        changes.append("engine updated")
    changes += ["new rule match: " + name for name in sorted(new_hits - old_hits)]
    changes += ["rule no longer matches: " + name for name in sorted(old_hits - new_hits)]
    changes += ["new child case: " + str(item.get("sha256"))[:16] for item in children if item.get("sha256") not in old_children]
    if view(before) != view(verdict):
        changes.append("verdict: {0} -> {1}".format(view(before), view(verdict)))
    timings = line.get("timings") or {}
    return {"exit": done.returncode, "reanalysed": not line.get("reused", False), "seconds": round(time.monotonic() - started, 1),
            "final": verdict.get("final") or verdict.get("classification"),
            "subtype": verdict.get("subtype"), "confidence": verdict.get("confidence"), "score": verdict.get("score"),
            "before": view(before), "after": view(verdict),
            "changes": changes or ["nothing changed: same rule matches, same verdict"],
            "reused": ["Ghidra export (the sample's code is the same; Re-run Ghidra redoes it)"]
                      + (["{0} unchanged child case(s)".format(len(children))] if children else []),
            "steps": {key: value for key, value in timings.items() if isinstance(value, (int, float))},
            "children": children,
            "error": "" if done.returncode == 0 else (done.stderr or done.stdout).strip()[-400:]}


def _hits(case: Path) -> set:
    """Names of the rules that matched the sample and its decoded layers (facts.json rule_scan / layers)."""
    facts = _read(case / "facts.json")
    names = {str(hit.get("rule") or hit.get("name")) for hit in (facts.get("rule_scan") or {}).get("hits") or [] if isinstance(hit, dict)}
    verdict = _read(case / "verdict.json")
    names |= {str(item.get("rule") or item) for item in verdict.get("family_rules") or [] if item}
    return {name for name in names if name and name != "None"}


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
    from engine.analysis.final_verdict import virtualizer

    protector = virtualizer(facts)
    if protector:   # virtualized code: a recipe for the outer stub does not reach the program
        options.append("static: none - {0} virtualizes the code (no recipe or key recovers it); judge it by its signer and "
                       "by what drops or loads it".format(protector))
    else:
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
    for name in ("status", "upx", "dynamic", "emulate", "emuunpack", "retriage"):
        item = sub.add_parser(name)
        item.add_argument("case")
        if name in ("upx", "dynamic"):
            item.add_argument("--no-retriage", action="store_true")
        if name in ("dynamic", "emulate", "emuunpack"):
            item.add_argument("--confirm", required=True, help="the sample's full SHA-256: the analyst's confirmation")
        if name == "dynamic":
            item.add_argument("--snapshot-taken", action="store_true", help="a revertible VM snapshot was taken")
            item.add_argument("--export", default="", help="DLL only: export rundll32 calls (default: first named export, else #1)")
            item.add_argument("--timeout-ms", type=int, default=0,
                              help="how long the sample runs before it is dumped and killed (default dynamic.timeout_ms)")
            item.add_argument("--until-timeout", action="store_true",
                              help="do not stop at the first unpacked stage: run the whole timeout, then dump (multi-stage loaders)")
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
    if args.command == "emuunpack":
        # the analyst confirmed this sample: its known packer's stub is emulated up to the OEP in a re-triage
        # (run_triage.py --emulate-unpack; the worker checks the confirmation and the gate again)
        if args.confirm.strip().lower() != case.name:
            show({"refused": "the confirmation names another sample (pass this case's full SHA-256)"})
            return 2
        result = retriage(case, ("--emulate-unpack",))
        verdict = _read(case / "verdict.json")
        result["unpack"] = {key: (verdict.get("static_unpack") or {}).get(key) for key in ("packer", "status", "tag", "oep_rva", "imports")}
        show(result)
        return 0 if str(result["unpack"].get("status") or "").startswith("unpacked") else 1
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

        result = dynamic.run(config, case, args.confirm, snapshot_confirmed=args.snapshot_taken, export=args.export,
                             timeout_ms=args.timeout_ms, until_timeout=args.until_timeout)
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
