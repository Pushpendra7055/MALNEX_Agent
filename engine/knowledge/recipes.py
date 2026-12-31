"""Recipe library: decode recipes that worked once, saved with a detector, run on every new case (static, no AI).

Recipe file ``knowledge\\recipes\\<id>.json``::

    {"id": "png-embedded-hex-shellcode", "status": "pending|active|retired", "title": "...",
     "detector": {
        "where": ["file", "layers", "resources", "children"],   which blobs of the case to try (default: all)
        "magic_hex": "89504e47", "at": 0,                       bytes the blob starts with (at offset ``at``)
        "contains": ["IEND"],                                   ASCII markers that must be in the blob
        "regex_hex": "[0-9a-fA-F]{512,}",                       input = first match of this bytes regex
        "min_size": 64, "max_size": 33554432
     },
     "source": {"kind": "concat", "ranges": [...]} | {"kind": "trailer", ...}   optional: the recipe input is built from
                                                             the blob that fired (recipe_runner sources, no ``layer``)
     "ops": [{"op": "hex_decode"}],                             the vendored recipe ops (recipe_tool.py ops)
     "expect": ["shellcode", "pe", "executable"],               output kinds that count as success
     "via": "hex text in a PNG",                                child label
     "provenance": {...}, "verified": {...}}

Without ``regex_hex`` the whole blob (from ``at``) is the input. With ``source`` the input is that trailer / concat
source over the whole blob (a prepended host rebuilt from its pieces); the detector only gates it. Outputs go to ``cases\\<sha>\\learned\\`` (read-only)
and are triaged as children of the case.
"""

from __future__ import annotations

import hashlib
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engine import knowledge

MAX_BLOBS = 64
_BASE = 1 << 62


def _blobs(case: Path, data: bytes, where: List[str]) -> List[Tuple[str, bytes]]:
    found: List[Tuple[str, bytes]] = []
    if "file" in where:
        found.append(("file", data))
    folders = {"layers": "layers", "resources": "dotnet/resources", "children": "lang/children"}
    for key, sub in folders.items():
        if key not in where:
            continue
        base = case / sub
        if not base.is_dir():
            continue
        for item in sorted(base.iterdir()):
            if len(found) >= MAX_BLOBS:
                break
            if item.is_file() and item.suffix.lower() != ".json" and item.stat().st_size <= 32 << 20:
                try:
                    found.append(("{0}/{1}".format(sub, item.name), item.read_bytes()))
                except OSError:
                    pass
    return found


def locate(detector: Dict[str, Any], blob: bytes) -> Optional[Tuple[int, int]]:
    """(offset, size) of the recipe input inside ``blob``, or None when the detector does not fire."""
    from ida_ai_malware_analyst_plugin.analysis import recipes

    size_min = int(detector.get("min_size") or 1)
    size_max = min(int(detector.get("max_size") or recipes.MAX_SOURCE_BYTES), recipes.MAX_SOURCE_BYTES)
    if len(blob) < size_min:
        return None
    magic = detector.get("magic_hex")
    at = int(detector.get("at") or 0)
    if magic:
        wanted = bytes.fromhex(str(magic))
        if blob[at:at + len(wanted)] != wanted:
            return None
    for marker in detector.get("contains") or ():
        if str(marker).encode("utf-8") not in blob:
            return None
    pattern = detector.get("regex_hex")
    if pattern:
        try:
            hit = re.search(str(pattern).encode("ascii"), blob)
        except re.error:
            return None
        if not hit:
            return None
        start, end = hit.span()
    else:
        start, end = at, len(blob)
    end = min(end, start + size_max)
    return (start, end - start) if end - start >= size_min else None


def run_one(entry: Dict[str, Any], blob: bytes) -> Tuple[Optional[bytes], str]:
    """Run the entry on one blob: (output or None, reason)."""
    from ida_ai_malware_analyst_plugin.analysis import layers as peeler
    from ida_ai_malware_analyst_plugin.analysis import recipes

    spot = locate(entry.get("detector") or {}, blob)
    if spot is None:
        return None, "detector did not fire"
    offset, size = spot
    source = entry.get("source")
    if isinstance(source, dict) and source.get("kind") in ("trailer", "concat"):
        from engine.unpack import recipe_runner

        if "layer" in source:
            return None, "bad recipe: a learned recipe source has no layer"
        try:
            if source["kind"] == "trailer":
                offset, size = recipe_runner.trailer_range(blob, source)
            else:
                blob = b"".join(blob[a:b] for a, b in recipe_runner.concat_ranges(blob, source))
                offset, size = 0, len(blob)
        except recipes.RecipeError as exc:
            return None, "source: {0}".format(exc)
    try:
        parsed = recipes.parse_recipe({"name": entry.get("id", "learned"), "ops": entry.get("ops") or [],
                                       "source": {"kind": "address", "address": _BASE + offset, "size": size}})
    except recipes.RecipeError as exc:
        return None, "bad recipe: {0}".format(exc)

    def read(address: int, length: int) -> Optional[bytes]:
        at = address - _BASE
        return blob[at:at + length] if 0 <= at and at + length <= len(blob) else None

    done = recipes.run_recipe(parsed, read)
    if not done.ok:
        return None, "recipe failed: {0}".format(getattr(done, "error", ""))[:200]
    kind, detail = peeler.classify(done.output)
    expect = [str(x) for x in entry.get("expect") or ("pe", "shellcode", "executable", "archive", "compressed")]
    if kind not in expect or "(weak)" in detail:
        return None, "output is {0} ({1}), expected {2}".format(kind, detail, "/".join(expect))
    return done.output, "{0} ({1})".format(kind, detail)


def misses(case: Path, data: bytes) -> List[Dict[str, str]]:
    """Active recipes whose detector recognised this file but that gave no usable output: [{"id", "reason"}]."""
    out: List[Dict[str, str]] = []
    for _path, entry in knowledge.entries("recipes"):
        detector = entry.get("detector") or {}
        where = [str(x) for x in detector.get("where") or ("file", "layers", "resources", "children")]
        reasons = []
        for source, blob in _blobs(case, data, where):
            try:
                output, reason = run_one(entry, blob)
            except Exception as exc:  # a bad entry never blocks the pipeline
                output, reason = None, "error: {0}".format(str(exc)[:120])
            if output is not None:
                reasons = []
                break
            if reason != "detector did not fire":
                reasons.append("{0}: {1}".format(source, reason))
        if reasons:
            out.append({"id": str(entry.get("id")), "reason": "; ".join(reasons[:2])[:300]})
    return out


def apply(case: Path, data: bytes) -> Tuple[List[Tuple[Path, str]], List[Dict[str, Any]]]:
    """Run every active recipe on the case's blobs; ([(child path, via)], facts)."""
    outputs: List[Tuple[Path, str]] = []
    facts: List[Dict[str, Any]] = []
    seen = set()
    for _path, entry in knowledge.entries("recipes"):
        detector = entry.get("detector") or {}
        where = [str(x) for x in detector.get("where") or ("file", "layers", "resources", "children")]
        for source, blob in _blobs(case, data, where):
            try:
                output, reason = run_one(entry, blob)
            except Exception as exc:  # a bad entry never blocks the pipeline
                output, reason = None, "error: {0}".format(str(exc)[:120])
            if output is None:
                continue
            digest = hashlib.sha256(output).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            folder = case / "learned"
            folder.mkdir(exist_ok=True)
            target = folder / "{0}_{1}.bin".format(entry["id"], digest[:12])
            if not target.is_file():
                target.write_bytes(output)
                target.chmod(stat.S_IREAD)
            via = "learned recipe {0} on {1}: {2}".format(entry["id"], source, entry.get("via") or reason)
            outputs.append((target, via))
            facts.append({"id": entry["id"], "source": source, "sha256": digest, "size": len(output), "result": reason})
    return outputs, facts
