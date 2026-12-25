"""Local deobfuscation results as Ghidra annotations: ``cases\\<sha256>\\annotations.json``.

Everything comes from the vendored code signals (no AI, nothing executed): resolved API hashes, ``p_<API>`` names of
the pointers they fill, decoded / stack strings, crypto constants, anti-analysis instructions, junk code, byte patches
for opaque branches, and a control-flow-flattening hint. ``ghidra_scripts\\apply_annotations.py`` writes them into the
saved project; patches are only listed there unless the analyst asks for them.
"""

from __future__ import annotations

import json
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from engine import ROOT, toolpaths
from ida_ai_malware_analyst_plugin.analysis import deobfuscation_fixes as fixes

APPLY_SCRIPT = ROOT / "ghidra_scripts" / "apply_annotations.py"
FORMAT_VERSION = 1
MAX_ITEMS = 5000
MAX_JUNK_PER_FUNCTION = 200
_CONDITIONAL = frozenset("ja jb jnb jbe jz jnz jg jl jge jle js jns jo jno jp jnp".split())


def _item(kind: str, action: str, address: int, value: str, tag: str = "CONFIRMED", **extra: Any) -> Dict[str, Any]:
    return dict({"kind": kind, "action": action, "address": "0x{0:X}".format(address), "value": value, "tag": tag}, **extra)


def flattening_hint(db: Any, address: int) -> Tuple[int, int, int]:
    """(dispatcher address, jumps back to it, state constants compared) or zeros. A block that at least 6 jumps of the
    function return to and that starts a chain of 4 or more compares with 32-bit constants looks like a dispatcher."""
    heads = db.func_items(address)
    if len(heads) < 60:
        return 0, 0, 0
    own = set(heads)
    incoming: Counter = Counter()
    for head in heads:
        for target, kind in db.refs_from.get(head, ()):
            if kind == "j" and target in own and target <= head:
                incoming[target] += 1
    for target, count in incoming.most_common(3):
        if count < 6:
            break
        start = heads.index(target)
        constants, branches = set(), 0
        for head in heads[start:start + 120]:
            decoded = db.insn(head)
            if decoded is None:
                continue
            name = decoded.mnemonic.lower()
            if name in ("cmp", "sub", "mov"):
                values = [op.value & 0xFFFFFFFF for op in db.operands(head) if op.kind == 5]
                constants.update(value for value in values if 0xFFFF < value < 0xFFFFFFF0)
            branches += name in _CONDITIONAL or name in ("je", "jne", "jae")
        if len(constants) >= 4 and branches >= 4:
            return target, count, len(constants)
    return 0, 0, 0


def build(triage: Any, modules: Any = None) -> Dict[str, Any]:
    """Annotations of a ``local_triage.LocalTriage`` (its ``db`` is needed for patches and the flattening hint)."""
    signals = getattr(triage.overview, "code_signals", None)
    items: List[Dict[str, Any]] = []
    notes: List[str] = []
    for proposal in fixes.hash_proposals(signals) + fixes.decoded_string_proposals(signals):
        action = "name" if proposal.operation == "rename_global" else "comment"
        items.append(_item(proposal.kind, action, proposal.address, proposal.value, evidence=list(proposal.evidence)))
    for function in getattr(signals, "functions", ()) or ():
        for label, found in (("crypto", function.crypto), ("anti_analysis", function.anti_analysis), ("pe_walk", function.pe_walk)):
            items += [_item(label, "comment", ea, "{0}: {1}".format(label.replace("_", " "), text)) for ea, text in found]
        if function.junk:
            items.append(_item("junk_code", "comment", function.address, "junk code: {0} no-op pattern(s) in this function".format(
                len(function.junk)), "INFERRED"))
            items += [_item("junk_code", "bookmark", ea, "junk: " + text, "INFERRED") for ea, text in function.junk[:MAX_JUNK_PER_FUNCTION]]
    for table in getattr(signals, "hash_tables", ()) or ():
        items += [_item("api_hash_table", "comment", ea, "API hash 0x{0:08X} -> {1} ({2})".format(value, api, table.algorithm))
                  for ea, value, api in table.entries]
    db = getattr(triage, "db", None)
    scanned = tuple(getattr(signals, "scanned_addresses", ()) or ())
    if db is None:
        notes.append("no Ghidra database on the triage object: no patches, no flattening hint")
    else:
        from engine.ghidra import ida_shim
        from ida_ai_malware_analyst_plugin.ida.code_reader import collect_patch_inputs

        if modules is None:
            modules, _triage_modules = ida_shim.install(db)
        for start, name, data, heads in collect_patch_inputs(modules, scanned):
            for patch in fixes.find_byte_patches(start, data, heads):
                items.append(_item("patch", "patch", patch.address, patch.description, "INFERRED", function=name,
                                   original=patch.original.hex(), replacement=patch.replacement.hex()))
        for address in scanned:
            block, jumps, constants = flattening_hint(db, address)
            if block:
                items.append(_item("flattening", "comment", block, "possible control-flow-flattening dispatcher: {0} jumps return "
                                   "here, {1} state constants compared".format(jumps, constants), "HYPOTHESIS"))
    unique = {(item["kind"], item["action"], item["address"], item["value"]): item for item in items}
    items = list(unique.values())
    if len(items) > MAX_ITEMS:
        notes.append("{0} annotations, first {1} kept".format(len(items), MAX_ITEMS))
        items = items[:MAX_ITEMS]
    return {"format_version": FORMAT_VERSION, "counts": dict(Counter(item["kind"] for item in items)), "notes": notes, "items": items}


def write(case: Path, value: Dict[str, Any]) -> Path:
    path = Path(case) / "annotations.json"
    path.write_text(json.dumps(value, indent=1, ensure_ascii=False), encoding="utf-8")
    return path


def from_case(config: Dict[str, Any], case: Path) -> Dict[str, Any]:
    """Build and write the annotations of an existing case from its cached Ghidra export."""
    from engine.analysis import local_triage
    from ida_ai_malware_analyst_plugin.analysis import rule_pack

    del config
    raw = Path(case) / "ghidra_raw.json"
    if not raw.is_file():
        raise SystemExit("no ghidra_raw.json in {0}: run run_triage.py first".format(case))
    value = build(local_triage.run(raw, Path(case) / "sample.bin", rule_pack.RulePackScan((), "", ())))
    write(case, value)
    return value


def apply_command(config: Dict[str, Any], case: Path, patch: bool = False) -> List[str]:
    tools = config["tools"]
    command = [tools["ghidra_python"], "-I", str(APPLY_SCRIPT), "--project-dir", str(Path(case) / "ghidra"),
               "--annotations", str(Path(case) / "annotations.json"), "--ghidra-install-dir", tools["ghidra_install_dir"]]
    return command + (["--patch"] if patch else [])


def apply(config: Dict[str, Any], case: Path, patch: bool = False, timeout_seconds: int = 600) -> Dict[str, Any]:
    """Write ``annotations.json`` into the case's saved Ghidra project (separate process, one transaction)."""
    missing = toolpaths.ghidra_missing(config)
    if missing:
        raise RuntimeError(missing)
    done = subprocess.run(apply_command(config, case, patch), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          errors="replace", timeout=timeout_seconds, env=toolpaths.ghidra_env(config))
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    if done.returncode != 0 or not lines:
        raise RuntimeError("annotations not applied: " + " | ".join((done.stderr or done.stdout).strip().splitlines()[-4:]))
    return json.loads(lines[-1])