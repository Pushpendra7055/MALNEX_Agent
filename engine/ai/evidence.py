"""Evidence index for the AI verdict check: every string that exists in the case, from the engine's own reading.

The AI facts sent to a model are a bounded selection (``ai_verdict.select_strings``); the check must not be
bounded the same way, or a real string the model saw elsewhere in the case (the .NET #US heap, a resource
name, a decoded layer) is refused as invented. Sources, all static:

* the sample, every layer / recipe output / carved resource / .NET payload in the case folder: ASCII and
  UTF-16LE runs;
* .NET metadata of each of those that is an assembly: #US user strings, #Strings names (types, methods,
  members, namespaces), manifest resource names, P/Invoke import names (ImplMap), module references and
  constant strings (Constant table: ``const string`` fields);
* the engine's JSON outputs (layers.json indicators and keys, ioc.json, dotnet\\dotnet.json, the verdict's
  hidden indicators).

Never indexed: anything the AI wrote (ai.json, ai_findings / model_evidence in verdict.json, recipes.json
notes, the reports), so a reply cannot validate itself. ``ai_verdict.normalize_evidence`` (lower case, refanged,
whitespace collapsed) is applied to each entry, the same normalisation the check applies to the cited text.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Iterator, List, Set

from ida_ai_malware_analyst_plugin.analysis import ai_verdict
from ida_ai_malware_analyst_plugin.analysis import dotnet_meta as dm

MAX_FILE_BYTES = 32 * 1024 * 1024        # read per file
MAX_FILES = 200
MAX_ENTRIES = 400000
MAX_ENTRY = 2000                         # characters kept of one string
MIN_RAW = 5                              # shortest raw byte run indexed (structured sources keep 4+)
MIN_STRUCTURED = 3

_ASCII = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_RAW)
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_RAW)
_JSON_SKIP = {"ai_findings", "model_evidence", "model_rationale", "ai", "notes", "headline", "summary", "reasoning"}


def raw_strings(data: bytes) -> Iterator[str]:
    """ASCII and UTF-16LE runs (any alignment for the wide ones)."""
    for match in _ASCII.finditer(data):
        yield match.group().decode("ascii")
    for start in (0, 1):
        for match in _WIDE.finditer(data, start):
            yield match.group().decode("utf-16-le")


def _us_heap(us: bytes) -> Iterator[str]:
    """Every #US entry in order (compressed length, UTF-16LE bytes, one trailing flag byte)."""
    pos = 1
    while pos < len(us):
        try:
            length, start = dm._compressed(us, pos)
        except (IndexError, ValueError):
            return
        if length == 0:
            pos = start
            continue
        text = us[start:start + max(0, length - 1)].decode("utf-16-le", "replace")
        if text:
            yield text
        pos = start + length


def dotnet_strings(data: bytes) -> List[str]:
    """#US, #Strings, manifest resource names, ImplMap import names, ModuleRef names and const strings."""
    try:
        sections, clr = dm.clr_header(data)
        md = dm.parse_metadata(data, dm._rva_to_off(clr["metadata_rva"], sections), clr["metadata_size"])
    except Exception:  # not .NET or malformed: the raw scan still covers it
        return []
    out: List[str] = []
    out += list(_us_heap(md.us))
    out += [part.decode("utf-8", "replace") for part in md.strings.split(b"\x00") if part]
    try:
        for row in md.rows("ManifestResource"):
            out.append(md.string(row["Name"]))
        for row in md.rows("ImplMap"):
            out.append(md.string(row["ImportName"]))
        for row in md.rows("ModuleRef"):
            out.append(md.string(row["Name"]))
        for row in md.rows("Constant"):      # const string fields / defaults: UTF-16LE in #Blob
            if row["Type"] & 0xFF == 0x0E:
                out.append(md.blob_at(row["Value"]).decode("utf-16-le", "replace"))
        for row in md.rows("TypeDef") + md.rows("TypeRef"):
            ns, name = md.string(row["Namespace"]), md.string(row["Name"])
            if ns:
                out.append(ns + "." + name)
    except Exception:
        pass
    return out


def _json_strings(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 12:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if key not in _JSON_SKIP:
                yield from _json_strings(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _json_strings(item, depth + 1)


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _binaries(case: Path) -> List[Path]:
    """The sample and what the engine decoded from it (in this folder only)."""
    files = [case / "sample.bin"]
    for pattern in ("layers/*.bin", "ai/recipe_*.bin", "dotnet/resources/*.bin", "dotnet/payloads/*.bin",
                    "carved/*.bin", "carve/*.bin", "unpacked/*.bin",
                    # engine output of the toolchain step: decompiled / disassembled Python, rebuilt statements
                    "lang/**/*.py", "lang/**/*.pycdas.txt", "lang/**/*.das.txt", "lang/**/*.1shot.das", "lang/children/*"):
        files += sorted(case.glob(pattern))
    return [path for path in dict.fromkeys(files) if path.is_file()][:MAX_FILES]


def _engine_json(case: Path) -> Iterator[str]:
    layers = _read_json(case / "layers.json") or {}
    if isinstance(layers, dict):
        for key in ("indicators", "recovered_keys", "final_payloads"):
            yield from _json_strings(layers.get(key))
    yield from _json_strings(_read_json(case / "ioc.json"))
    dotnet = _read_json(case / "dotnet" / "dotnet.json") or {}
    if isinstance(dotnet, dict):
        for key in ("metadata", "resources", "decoded_strings", "hidden_indicators", "static_arrays", "payloads",
                    "entry_point", "assembly"):
            yield from _json_strings(dotnet.get(key))
    verdict = _read_json(case / "verdict.json") or {}
    if isinstance(verdict, dict):
        yield from _json_strings(verdict.get("hidden_indicators"))
    for path in sorted(case.glob("dotnet/payloads/*.json"))[:40]:
        yield from _json_strings(_read_json(path))


def build(case: Path, extra: Iterable[str] = ()) -> Set[str]:
    """Normalised strings that exist in the case (see the module docstring)."""
    index: Set[str] = set()

    def add(texts: Iterable[str], minimum: int) -> bool:
        for text in texts:
            if not isinstance(text, str):
                continue
            norm = ai_verdict.normalize_evidence(text[:MAX_ENTRY])
            if len(norm) >= minimum:
                index.add(norm)
                if len(index) >= MAX_ENTRIES:
                    return False
        return True

    add(extra, MIN_STRUCTURED)
    for path in _binaries(case):
        try:
            with path.open("rb") as handle:
                data = handle.read(MAX_FILE_BYTES)
        except OSError:
            continue
        if data[:2] == b"MZ" and not add(dotnet_strings(data), MIN_STRUCTURED):
            break
        if not add(raw_strings(data), MIN_RAW):
            break
    add(_engine_json(case), MIN_STRUCTURED)
    return index
