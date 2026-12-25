"""Windows Installer databases read as an OLE file. The Windows Installer API is never used."""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

MAX_ROWS = 20000
MAX_STREAM = 64 * 1024 * 1024
_WANTED = ("CustomAction", "Property", "Binary", "File", "Registry", "InstallExecuteSequence", "InstallUISequence",
           "ServiceInstall", "Shortcut")
_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
_TYPES = {1: "DLL in the package", 2: "EXE in the package", 5: "JScript in the package", 6: "VBScript in the package",
          17: "DLL installed", 18: "EXE installed", 21: "installed JScript", 22: "installed VBScript", 34: "command line",
          37: "inline JScript", 38: "inline VBScript", 50: "command line (property)", 51: "set property",
          53: "JScript (property)", 54: "VBScript (property)"}


@dataclass
class Package:
    tables: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    streams: List[Tuple[str, int]] = field(default_factory=list)      # (decoded name, size)
    actions: List[Dict[str, Any]] = field(default_factory=list)
    binaries: Dict[str, bytes] = field(default_factory=dict)
    cabinets: Dict[str, bytes] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)


def decode_name(name: str) -> str:
    """Stream names are packed two characters per code unit in U+3800..U+4840."""
    out = []
    for char in name:
        code = ord(char)
        if 0x3800 <= code < 0x4800:
            code -= 0x3800
            out.append(_ALPHABET[code & 0x3F] + _ALPHABET[code >> 6])
        elif 0x4800 <= code < 0x4840:
            out.append(_ALPHABET[code - 0x4800])
        elif code == 0x4840:
            out.append("!")
        else:
            out.append(char)
    return "".join(out)


def _strings(pool: bytes, data: bytes) -> Tuple[List[str], int]:
    codepage, high = struct.unpack_from("<HH", pool, 0)
    codec = {65001: "utf-8", 0: "latin-1"}.get(codepage, "cp{0}".format(codepage))
    try:
        "".encode(codec)
    except LookupError:
        codec = "latin-1"
    output, offset, position = [""], 0, 4
    while position + 4 <= len(pool):
        size, references = struct.unpack_from("<HH", pool, position)
        position += 4
        if size == 0 and references:         # string longer than 64 KiB: size continues in the next entry
            low, top = struct.unpack_from("<HH", pool, position) if position + 4 <= len(pool) else (0, 0)
            size = (top << 16) | low if not top else (references << 16) | low
            position += 4
        output.append(data[offset:offset + size].decode(codec, "replace"))
        offset += size
    return output, 3 if high & 0x8000 else 2


def _table(blob: bytes, columns: List[Tuple[str, int]], strings: List[str], width: int) -> List[Dict[str, Any]]:
    """Tables are stored column by column."""
    # 0x0900 (optionally nullable) is a stream column: a 2-byte flag, not a string index
    binary = [(kind & ~0x3000) == 0x900 for _name, kind in columns]
    sizes = [2 if stream else (width if kind & 0x800 else (4 if (kind & 0xFF) == 4 else 2))
             for (_name, kind), stream in zip(columns, binary)]
    count = min(MAX_ROWS, len(blob) // sum(sizes)) if sizes else 0
    total = len(blob) // sum(sizes) if sizes else 0
    rows: List[Dict[str, Any]] = [{} for _ in range(count)]
    base = 0
    for (name, kind), size, stream in zip(columns, sizes, binary):
        for index in range(count):
            value = int.from_bytes(blob[base + index * size:base + (index + 1) * size], "little")
            if stream:
                rows[index][name] = value
            elif kind & 0x800:
                rows[index][name] = strings[value] if value < len(strings) else ""
            else:
                rows[index][name] = value - (0x80000000 if size == 4 else 0x8000) if value else None
        base += total * size
    return rows


def parse(data: bytes) -> Package:
    import olefile

    package = Package()
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        names = {}
        for entry in ole.listdir(streams=True, storages=False)[:5000]:
            if len(entry) == 1:
                names[decode_name(entry[0])] = entry
                package.streams.append((decode_name(entry[0]), ole.get_size(entry)))

        def read(name: str) -> bytes:
            entry = names.get(name)
            return ole.openstream(entry).read(MAX_STREAM) if entry and ole.get_size(entry) <= MAX_STREAM else b""

        strings, width = _strings(read("!_StringPool"), read("!_StringData"))
        schema: Dict[str, List[Tuple[int, str, int]]] = {}
        for row in _table(read("!_Columns"), [("Table", 0x800), ("Number", 2), ("Name", 0x800), ("Type", 2)], strings, width):
            schema.setdefault(row["Table"], []).append((row["Number"] or 0, row["Name"], (row["Type"] or 0) & 0xFFFF))
        for table in _WANTED:
            if table in schema and "!" + table in names:
                columns = [(name, kind) for _number, name, kind in sorted(schema[table])]
                package.tables[table] = _table(read("!" + table), columns, strings, width)
        scheduled = {row.get("Action") for name in ("InstallExecuteSequence", "InstallUISequence")
                     for row in package.tables.get(name, ()) if (row.get("Sequence") or 0) != 0}
        for row in package.tables.get("CustomAction", ()):
            kind = int(row.get("Type") or 0)
            package.actions.append({
                "name": row.get("Action", ""), "type": kind, "what": _TYPES.get(kind & 0x3F, "type {0}".format(kind & 0x3F)),
                "source": row.get("Source") or "", "target": row.get("Target") or "",
                "scheduled": row.get("Action") in scheduled, "deferred_system": bool(kind & 0x800 and kind & 0x400)})
        total = 0
        for name, size in package.streams:
            if total + size > 2 * MAX_STREAM or name.startswith("!") or name.startswith("\x05"):
                continue
            blob = read(name)
            total += len(blob)
            if name.startswith("Binary."):
                package.binaries[name[7:]] = blob
            elif blob[:4] == b"MSCF":
                package.cabinets[name] = blob
    if not package.tables:
        package.notes.append("no readable installer tables")
    return package
