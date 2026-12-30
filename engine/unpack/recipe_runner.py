"""Runs a decode recipe (L4 or the analyst writes it, the engine runs it) against a case and keeps the output.

Recipe: ``{"name", "source", "ops", "note"}`` with the vendored ``recipes.py`` ops. Sources:

    {"kind": "offset", "offset": 1024, "size": 4096}               file offset in the sample
    {"kind": "offset", "layer": 3, "offset": 0, "size": 4096}      offset in a peeled layer
    {"kind": "address", "address": "0x401000", "size": 64}         virtual address of the PE
    {"kind": "hex", "data": "..."} / {"kind": "string", "text": "..."}
    {"kind": "trailer", "magic": "ODBN0001", "trailer_size": 32, "size_at": 8, "size_width": 8}
        the blob that ends where a fixed-size trailer at the end of the file (or layer) starts; the trailer starts with
        ``magic`` (or ``magic_hex``) and holds the blob size (``size_at``, 4 or 8 bytes little-endian) or its start offset
        (``offset_at`` / ``offset_width``); optional ``layer``
    {"kind": "concat", "ranges": [{"offset": -41472}, {"offset": 41472, "end": -41472}]}
        the listed ranges joined in order (a prepended / appended host rebuilt from its pieces). ``offset`` and ``end``
        count from the end of the input when negative; a range has ``end`` or ``size`` (neither: to the end); optional
        ``layer``. At most 16 ranges.

Address, offset, trailer and concat inputs may be up to ``recipes.MAX_SOURCE_BYTES`` (32 MiB, the peel's layer limit).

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
#: bytes a trailer / concat source builds are handed to the parser as addresses in this window
_JOIN_BASE = 1 << 61
MAX_RANGES = 16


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


def _layer_index(source: Dict[str, Any]) -> int:
    index = source.get("layer", 0)
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise recipes.RecipeError("source.layer must be a layer index")
    return index


def _int(value: Any, where: str, minimum: int, maximum: int) -> int:
    return recipes._int_value(value, where, minimum, maximum)


def _magic(source: Dict[str, Any]) -> bytes:
    if "magic_hex" in source:
        return recipes._hex_value(source["magic_hex"], "source.magic_hex", 2, 64)
    text = source.get("magic")
    if not isinstance(text, str) or not 2 <= len(text.encode("latin-1", "replace")) <= 64:
        raise recipes.RecipeError("a trailer source needs magic (2..64 characters) or magic_hex")
    return text.encode("latin-1", "replace")


def trailer_range(data: bytes, source: Dict[str, Any]) -> Tuple[int, int]:
    """(start, size) of the blob that a trailer at the end of ``data`` describes."""
    extra = set(source) - {"kind", "layer", "magic", "magic_hex", "trailer_size", "size_at", "size_width",
                           "offset_at", "offset_width", "base"}
    if extra:
        raise recipes.RecipeError("unknown trailer source key(s): " + ", ".join(sorted(extra)))
    magic = _magic(source)
    size = _int(source.get("trailer_size", 0), "source.trailer_size", len(magic), 4096)
    if size > len(data):
        raise recipes.RecipeError("the input is shorter than the trailer")
    tail = len(data) - size
    if data[tail:tail + len(magic)] != magic:
        raise recipes.RecipeError("trailer magic not found {0} bytes before the end".format(size))

    def field(at_key: str, width_key: str) -> int:
        at = _int(source[at_key], "source." + at_key, 0, size - 4)
        width = _int(source.get(width_key, 4), "source." + width_key, 4, 8)
        if width not in (4, 8) or at + width > size:
            raise recipes.RecipeError("source.{0} must be 4 or 8 bytes inside the trailer".format(width_key))
        return int.from_bytes(data[tail + at:tail + at + width], "little")

    if "size_at" in source:
        length = field("size_at", "size_width")
        start = tail - length
    elif "offset_at" in source:
        # the offset field counts from the start of the file; ``base`` is where this input starts in that file
        start = field("offset_at", "offset_width") - _int(source.get("base", 0), "source.base", 0, _WINDOW)
        length = tail - start
    else:
        raise recipes.RecipeError("a trailer source needs size_at or offset_at")
    if not 0 <= start < tail or not 0 < length <= recipes.MAX_SOURCE_BYTES:
        raise recipes.RecipeError("the trailer's blob range ({0}, {1} bytes) is not inside the input".format(start, length))
    return start, length


def concat_ranges(data: bytes, source: Dict[str, Any]) -> List[Tuple[int, int]]:
    """[(start, end)] of a concat source, negative positions resolved against ``len(data)``."""
    extra = set(source) - {"kind", "layer", "ranges"}
    ranges = source.get("ranges")
    if extra or not isinstance(ranges, list) or not 1 <= len(ranges) <= MAX_RANGES:
        raise recipes.RecipeError("a concat source has keys kind, ranges (1..{0} objects) and optional layer".format(MAX_RANGES))
    size = len(data)
    out: List[Tuple[int, int]] = []
    for number, item in enumerate(ranges):
        where = "source.ranges[{0}]".format(number)
        if not isinstance(item, dict) or set(item) - {"offset", "end", "size"} or "offset" not in item \
                or ("end" in item and "size" in item):
            raise recipes.RecipeError(where + " has offset and one of end / size (or neither: to the end)")
        start = _int(item["offset"], where + ".offset", -size, size)
        start += size if start < 0 else 0
        if "size" in item:
            end = start + _int(item["size"], where + ".size", 1, recipes.MAX_SOURCE_BYTES)
        elif "end" in item:
            end = _int(item["end"], where + ".end", -size, size)
            end += size if end < 0 else 0
        else:
            end = size
        if not 0 <= start < end <= size:
            raise recipes.RecipeError("{0} is empty or outside the input ({1} bytes)".format(where, size))
        out.append((start, end))
    if sum(end - start for start, end in out) > recipes.MAX_SOURCE_BYTES:
        raise recipes.RecipeError("concat source exceeds {0} bytes".format(recipes.MAX_SOURCE_BYTES))
    return out


def _prepare(case: Path, value: Any) -> Tuple[recipes.Recipe, bytes, str, List[Tuple[int, int, int]], Optional[int], bytes]:
    """(recipe, base bytes, base sha256, VA map, file offset of the input or None, joined input of a concat source)."""
    if not isinstance(value, dict):
        raise recipes.RecipeError("recipe must be a JSON object")
    value = json.loads(json.dumps(value))
    source = value.get("source")
    index = 0
    if isinstance(source, dict) and source.get("kind") in ("trailer", "concat"):
        index = _layer_index(source)
        data, digest = _layer_data(case, index)
        if source["kind"] == "trailer":
            start, length = trailer_range(data, source)
            value["source"] = {"kind": "address", "address": _OFFSET_BASE + start, "size": length}
            return recipes.parse_recipe(value), data, digest, [], start, b""
        joined = b"".join(data[start:end] for start, end in concat_ranges(data, source))
        value["source"] = {"kind": "address", "address": _JOIN_BASE, "size": len(joined)}
        return recipes.parse_recipe(value), data, digest, [], None, joined
    if isinstance(source, dict) and source.get("kind") == "offset":
        extra = set(source) - {"kind", "offset", "size", "layer"}
        if extra or "offset" not in source or "size" not in source:
            raise recipes.RecipeError("an offset source has keys kind, offset, size (and optional layer)")
        index = _layer_index(source)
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
    return recipe, data, digest, spans, where, b""


def run(case: Path, recipe: Any, save: bool = True) -> Dict[str, Any]:
    """Run ``recipe`` (JSON text or object). Never raises for a bad recipe: ``ok`` / ``error`` say what happened."""
    case = Path(case)
    try:
        if isinstance(recipe, str):
            if len(recipe) > recipes.MAX_INPUT_BYTES * 3:   # literal sources are bounded by MAX_INPUT_BYTES
                raise recipes.RecipeError("recipe text too long")
            recipe = json.loads(recipes.strip_json_fence(recipe))
        parsed, data, parent_sha, spans, where, joined = _prepare(case, recipe)
    except (recipes.RecipeError, ValueError, OSError) as exc:
        return {"ok": False, "error": str(exc)[:400]}

    def read(address: int, size: int) -> Optional[bytes]:
        if joined and _JOIN_BASE <= address < _JOIN_BASE + _WINDOW:
            at = address - _JOIN_BASE
            return joined[at:at + size] if at + size <= len(joined) else None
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