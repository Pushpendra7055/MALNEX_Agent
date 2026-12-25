"""Runs a decode recipe (L4 or the analyst writes it, the engine runs it) against a case and keeps the output.

Recipe: ``{"name", "source", "ops", "note"}`` with the vendored ``recipes.py`` ops. Sources:

    {"kind": "offset", "offset": 1024, "size": 4096}               file offset in the sample
    {"kind": "offset", "layer": 3, "offset": 0, "size": 4096}      offset in a peeled layer
    {"kind": "address", "address": "0x401000", "size": 64}         virtual address of the PE
    {"kind": "hex", "data": "..."} / {"kind": "string", "text": "..."}

A valid output goes to ``layers\\recipe_<n>_<kind>.bin`` (read-only) and into ``layers.json``. The entries are also kept
in ``layers\\recipes.json``: a new peel rewrites ``layers.json``, and :func:`merge` puts them back.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis import layers as peeler
from ida_ai_malware_analyst_plugin.analysis import recipes

VALID_KINDS = ("pe", "shellcode", "executable", "archive", "compressed", "text", "utf16_text")
#: file offsets are handed to the vendored parser as addresses in this window, far above any image base
_OFFSET_BASE = 1 << 62
_WINDOW = 1 << 40


def describe_ops() -> List[Dict[str, Any]]:
    return recipes.describe_ops()


def _load(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _store(path: Path, value: Dict[str, Any]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def _layer_data(case: Path, index: int) -> Tuple[bytes, str]:
    if index == 0:
        data = (case / "sample.bin").read_bytes()
        return data, hashlib.sha256(data).hexdigest()
    for entry in _load(case / "layers.json").get("layers", []):
        if entry.get("index") == index and entry.get("file"):
            data = (case / "layers" / Path(str(entry["file"])).name).read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if digest != entry.get("sha256"):
                raise recipes.RecipeError("layer {0} on disk does not match layers.json".format(index))
            return data, digest
    raise recipes.RecipeError("layer {0} is not in layers.json (or was not written to disk)".format(index))


def _va_map(data: bytes) -> List[Tuple[int, int, int]]:
    """(virtual address, file offset, size) of the headers and sections."""
    import pefile

    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return []
    base = pe.OPTIONAL_HEADER.ImageBase
    spans = [(base, 0, pe.OPTIONAL_HEADER.SizeOfHeaders)]
    for section in pe.sections:
        raw = section.PointerToRawData & ~0x1FF if pe.OPTIONAL_HEADER.FileAlignment >= 0x200 else section.PointerToRawData
        spans.append((base + section.VirtualAddress, raw, min(section.SizeOfRawData, max(0, len(data) - raw))))
    return spans


def _offset_of(spans: List[Tuple[int, int, int]], address: int, size: int) -> Optional[int]:
    return next((raw + address - va for va, raw, length in spans if va <= address and address + size <= va + length), None)


def _prepare(case: Path, value: Any) -> Tuple[recipes.Recipe, bytes, str, List[Tuple[int, int, int]], Optional[int]]:
    """(recipe, base bytes, base sha256, VA map, file offset of the input or None)."""
    if not isinstance(value, dict):
        raise recipes.RecipeError("recipe must be a JSON object")
    value = json.loads(json.dumps(value))
    source = value.get("source")
    index = 0
    if isinstance(source, dict) and source.get("kind") == "offset":
        extra = set(source) - {"kind", "offset", "size", "layer"}
        if extra or "offset" not in source or "size" not in source:
            raise recipes.RecipeError("an offset source has keys kind, offset, size (and optional layer)")
        index = source.get("layer", 0)
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            raise recipes.RecipeError("source.layer must be a layer index")
        offset = recipes._int_value(source["offset"], "source.offset", 0, _WINDOW)
        value["source"] = {"kind": "address", "address": _OFFSET_BASE + offset, "size": source["size"]}
    recipe = recipes.parse_recipe(value)
    data, digest = _layer_data(case, index)
    spans = _va_map(data)
    where = None
    if recipe.source.kind == "address":
        address, size = int(recipe.source.address or 0), int(recipe.source.size or 0)
        where = address - _OFFSET_BASE if address >= _OFFSET_BASE else _offset_of(spans, address, size)
        if where is None:
            raise recipes.RecipeError("0x{0:X}+{1} is not backed by file bytes".format(address, size))
        if where + size > len(data):
            raise recipes.RecipeError("offset range ends past the end of the input ({0} bytes)".format(len(data)))
    return recipe, data, digest, spans, where


def run(case: Path, recipe: Any, save: bool = True) -> Dict[str, Any]:
    """Run ``recipe`` (JSON text or object). Never raises for a bad recipe: ``ok`` / ``error`` say what happened."""
    case = Path(case)
    try:
        if isinstance(recipe, str):
            if len(recipe) > recipes.MAX_INPUT_BYTES * 3:
                raise recipes.RecipeError("recipe text too long")
            recipe = json.loads(recipes.strip_json_fence(recipe))
        parsed, data, parent_sha, spans, where = _prepare(case, recipe)
    except (recipes.RecipeError, ValueError, OSError) as exc:
        return {"ok": False, "error": str(exc)[:400]}

    def read(address: int, size: int) -> Optional[bytes]:
        at = address - _OFFSET_BASE if address >= _OFFSET_BASE else _offset_of(spans, address, size)
        return data[at:at + size] if at is not None and at + size <= len(data) else None

    done = recipes.run_recipe(parsed, read)
    summary = done.to_dict()
    summary["recipe"] = recipes.recipe_summary(parsed)
    if not done.ok:
        return summary
    kind, detail = peeler.classify(done.output)
    summary.update({"kind": kind, "detail": detail, "sha256": hashlib.sha256(done.output).hexdigest(),
                    "valid": kind in VALID_KINDS and "(weak)" not in detail, "saved": ""})
    if not summary["valid"]:
        summary["validation"] = "output is not a recognised layer ({0}, {1}): not saved".format(kind, detail)
    elif save:
        entry = _save(case, recipe, parsed, done.output, kind, detail, parent_sha, where)
        summary["saved"], summary["layer"] = entry["file"], entry["index"]
    return summary


def _save(case: Path, original: Dict[str, Any], parsed: recipes.Recipe, output: bytes, kind: str, detail: str,
          parent_sha: str, where: Optional[int]) -> Dict[str, Any]:
    folder = case / "layers"
    folder.mkdir(exist_ok=True)
    ledger_path = folder / "recipes.json"
    ledger = _load(ledger_path)
    entries = ledger.setdefault("entries", [])
    digest = hashlib.sha256(output).hexdigest()
    tree = _load(case / "layers.json")
    for item in tree.get("layers", []):
        if item.get("sha256") == digest and item.get("file"):
            return item   # already known, from the peel or an earlier recipe
    number = max([int(item.get("number", 0)) for item in entries] or [0]) + 1
    path = folder / "recipe_{0}_{1}.bin".format(number, kind)
    while path.exists():
        number += 1
        path = folder / "recipe_{0}_{1}.bin".format(number, kind)
    path.write_bytes(output)
    path.chmod(stat.S_IREAD)
    ops = [op.to_dict() for op in parsed.ops]
    if where is not None:
        ops.insert(0, {"op": "slice", "start": where, "end": where + int(parsed.source.size or 0)})
    entry = {
        "number": number, "parent_sha256": parent_sha, "method": "recipe: " + parsed.name,
        "ops": ops if where is not None else None, "offset": where if where is not None else -1, "size": len(output),
        "sha256": digest, "kind": kind, "detail": detail, "entropy": round(peeler.entropy(output[:1 << 20]), 3),
        "indicators": [{"kind": k, "value": v} for k, v in peeler.layer_indicators(output, kind)],
        "file": path.name, "recipe": original}
    entries[:] = [item for item in entries if item.get("sha256") != digest] + [entry]
    _store(ledger_path, ledger)
    merge(case)
    return next(item for item in _load(case / "layers.json")["layers"] if item.get("sha256") == digest)


def merge(case: Path) -> int:
    """Put the saved recipe layers (``layers\\recipes.json``) into ``layers.json``; returns how many were added.
    Existing entries are kept as they are. Call it after a peel has rewritten ``layers.json``."""
    case = Path(case)
    pending = list(_load(case / "layers" / "recipes.json").get("entries", []))
    if not pending:
        return 0
    path = case / "layers.json"
    tree = _load(path)
    if path.is_file() and not tree:
        raise ValueError("layers.json is unreadable: not touched")
    if not tree.get("layers"):
        data = (case / "sample.bin").read_bytes()
        kind, detail = peeler.classify(data)
        tree["layers"] = [{"index": 0, "parent": None, "depth": 0, "method": "input", "ops": [], "offset": 0,
                           "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "kind": kind, "detail": detail,
                           "entropy": round(peeler.entropy(data[:1 << 20]), 3), "indicators": [], "file": ""}]
    layers = tree["layers"]
    chains, payloads = tree.setdefault("chains", {}), tree.setdefault("final_payloads", [])
    indicators = tree.setdefault("indicators", [])
    added = 0
    for entry in pending:   # in creation order, so a recipe on a recipe layer finds its parent
        known = {item.get("sha256"): item for item in layers}
        if entry["sha256"] in known or not (case / "layers" / entry["file"]).is_file():
            continue
        parent = known.get(entry["parent_sha256"], layers[0])
        index = max(int(item["index"]) for item in layers) + 1
        layers.append({"index": index, "parent": parent["index"], "depth": int(parent["depth"]) + 1,
                       **{key: entry[key] for key in ("method", "ops", "offset", "size", "sha256", "kind", "detail",
                                                      "entropy", "indicators", "file", "recipe")}})
        above = [] if parent["index"] == 0 else chains.get(str(parent["index"]))
        chains[str(index)] = above + entry["ops"] if entry["ops"] is not None and above is not None else None
        if entry["kind"] in ("pe", "shellcode"):
            payloads[:] = [item for item in payloads if item != parent["index"]] + [index]
        for item in entry["indicators"]:
            if not any(old.get("kind") == item["kind"] and old.get("value") == item["value"] for old in indicators):
                indicators.append(dict(item, layer=index))
        added += 1
    if added:
        _store(path, tree)
    return added