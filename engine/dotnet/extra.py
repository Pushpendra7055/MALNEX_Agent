""".NET data the verdict reader does not need but unpacking does (static, never raises on bad input).

- ``static_field_data``: initial bytes of static fields (FieldRVA: ``byte[] key = { ... }`` compiles to
  ``RuntimeHelpers.InitializeArray`` over such a blob) - where keys, IVs and encoded payloads live.
- ``manifest_resources``: the embedded resource blobs.
- ``resource_entries``: the entries of a ``.resources`` file (System.Resources binary format, magic
  0xBEEFCACE), so a ``byte[]`` / stream / string entry can be peeled on its own.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis import dotnet_meta as dm

MAX_FIELD_BYTES = 16 * 1024 * 1024
RESOURCES_MAGIC = 0xBEEFCACE
_PRIMITIVE_SIZES = {0x02: 1, 0x03: 2, 0x04: 1, 0x05: 1, 0x06: 2, 0x07: 2, 0x08: 4, 0x09: 4, 0x0A: 8, 0x0B: 8,
                    0x0C: 4, 0x0D: 8}


def _open(data: bytes):
    sections, clr = dm.clr_header(data)
    md = dm.parse_metadata(data, dm._rva_to_off(clr["metadata_rva"], sections), clr["metadata_size"])
    return sections, clr, md


def _type_name(md, index: int) -> str:
    rows = md.rows("TypeDef")
    if not 1 <= index <= len(rows):
        return "?"
    ns = md.string(rows[index - 1]["Namespace"])
    return (ns + "." if ns else "") + md.string(rows[index - 1]["Name"])


def static_field_data(data: bytes) -> List[Dict[str, object]]:
    """[{field, owner, size, offset, data}] for every FieldRVA row whose size can be determined."""
    try:
        sections, _clr, md = _open(data)
    except Exception:
        return []
    fields = md.rows("Field")
    typedefs = md.rows("TypeDef")
    layouts = {row["Parent"]: row["ClassSize"] for row in md.rows("ClassLayout")}
    owner: Dict[int, int] = {}
    for i, row in enumerate(typedefs):
        end = typedefs[i + 1]["FieldList"] if i + 1 < len(typedefs) else len(fields) + 1
        for f in range(row["FieldList"], end):
            owner[f] = i + 1
    out: List[Dict[str, object]] = []
    for row in md.rows("FieldRVA"):
        index = row["Field"]
        if not 1 <= index <= len(fields) or not row["RVA"]:
            continue
        signature = md.blob_at(fields[index - 1]["Signature"])
        size = 0
        try:
            if len(signature) >= 2 and signature[0] == 0x06:
                head = signature[1]
                if head in _PRIMITIVE_SIZES:
                    size = _PRIMITIVE_SIZES[head]
                elif head == 0x11:  # VALUETYPE TypeDefOrRef
                    coded, _pos = dm._compressed(signature, 2)
                    table, type_index = dm._coded(coded, "TypeDefOrRef")
                    if table == 0x02:
                        size = int(layouts.get(type_index, 0))
        except (IndexError, dm.DotNetError):
            size = 0
        if not 0 < size <= MAX_FIELD_BYTES:
            continue
        try:
            offset = dm._rva_to_off(row["RVA"], sections)
        except dm.DotNetError:
            continue
        blob = data[offset:offset + size]
        if len(blob) != size:
            continue
        out.append({"field": md.string(fields[index - 1]["Name"]), "owner": _type_name(md, owner.get(index, 0)),
                    "size": size, "offset": offset, "data": blob})
    return out


def manifest_resources(data: bytes) -> List[Dict[str, object]]:
    """[{name, offset, data}] for each embedded (not linked) manifest resource."""
    try:
        sections, clr, md = _open(data)
    except Exception:
        return []
    if not clr["resources_rva"]:
        return []
    try:
        base = dm._rva_to_off(clr["resources_rva"], sections)
    except dm.DotNetError:
        return []
    out = []
    for row in md.rows("ManifestResource"):
        if row["Implementation"]:
            continue
        offset = base + row["Offset"]
        if offset + 4 > len(data):
            continue
        length = struct.unpack_from("<I", data, offset)[0]
        blob = data[offset + 4:offset + 4 + length]
        out.append({"name": md.string(row["Name"]), "offset": offset + 4, "data": blob})
    return out


def string_constants(data: bytes, limit: int = 4000) -> List[str]:
    """Every string literal in the metadata, in heap order: the #US heap (``ldstr``) walked as a whole - so strings
    of method bodies an obfuscator encrypted still count - and ``const string`` fields (Constant table, a UTF-16
    blob). Unique, at most ``limit``."""
    try:
        _sections, _clr, md = _open(data)
    except Exception:
        return []
    out: Dict[str, None] = {}
    heap = md.us or b""
    pos = 1
    while pos < len(heap) and len(out) < limit:
        try:
            length, start = dm._compressed(heap, pos)
        except (IndexError, dm.DotNetError):
            break
        if length == 0:
            pos = start
            continue
        out.setdefault(heap[start:start + length - 1].decode("utf-16-le", "replace"), None)
        pos = start + length
    for row in md.rows("Constant"):
        if len(out) >= limit:
            break
        if row.get("Type") == 0x0E:   # ELEMENT_TYPE_STRING
            raw = md.blob_at(row["Value"])
            if raw and len(raw) % 2 == 0:
                out.setdefault(raw.decode("utf-16-le", "replace"), None)
    out.pop("", None)
    return list(out)


def _read_7bit(blob: bytes, pos: int) -> Tuple[int, int]:
    value, shift = 0, 0
    while True:
        if pos >= len(blob) or shift > 28:
            raise ValueError("bad 7-bit integer")
        byte = blob[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7


def _read_string(blob: bytes, pos: int, encoding: str) -> Tuple[str, int]:
    length, pos = _read_7bit(blob, pos)
    if pos + length > len(blob):
        raise ValueError("string past the end")
    return blob[pos:pos + length].decode(encoding, "replace"), pos + length


# System.Resources.ResourceTypeCode
_TYPE_CODES = {0: "null", 1: "string", 2: "bool", 3: "char", 4: "byte", 5: "sbyte", 6: "int16", 7: "uint16",
               8: "int32", 9: "uint32", 10: "int64", 11: "uint64", 12: "single", 13: "double", 14: "decimal",
               15: "datetime", 16: "timespan", 0x20: "byte[]", 0x21: "stream"}


def resource_entries(blob: bytes) -> Optional[List[Dict[str, object]]]:
    """Entries of a .resources blob: [{name, type, data}], ``data`` as bytes (strings UTF-8 encoded).
    ``None`` when the blob is not a .resources file; a damaged one yields what could be read."""
    try:
        if len(blob) < 28 or struct.unpack_from("<I", blob, 0)[0] != RESOURCES_MAGIC:
            return None
        skip = struct.unpack_from("<i", blob, 8)[0]
        pos = 12 + skip
        version, count, type_count = struct.unpack_from("<iii", blob, pos)
        pos += 12
        types = []
        for _ in range(type_count):
            name, pos = _read_string(blob, pos, "utf-8")
            types.append(name)
        while pos % 8:   # "PADPADPAD" alignment
            pos += 1
        pos += 4 * count   # name hashes
        name_positions = list(struct.unpack_from("<{0}i".format(count), blob, pos))
        pos += 4 * count
        data_section = struct.unpack_from("<i", blob, pos)[0]
        names_start = pos + 4
    except (struct.error, ValueError):
        return None
    entries = []
    for name_pos in name_positions:
        try:
            name, after = _read_string(blob, names_start + name_pos, "utf-16-le")
            entries.append((name, struct.unpack_from("<i", blob, after)[0]))
        except (struct.error, ValueError):
            continue
    offsets = sorted(offset for _name, offset in entries)
    out: List[Dict[str, object]] = []
    for name, offset in entries:
        start = data_section + offset
        later = [item for item in offsets if item > offset]
        end = data_section + later[0] if later else len(blob)
        try:
            code, pos = _read_7bit(blob, start)
            if version < 2:
                kind = types[code] if 0 <= code < len(types) else "type#{0}".format(code)
                value = blob[pos:end]
            elif code == 1:
                text, _ = _read_string(blob, pos, "utf-8")
                kind, value = "string", text.encode("utf-8")
            elif code in (0x20, 0x21):
                length = struct.unpack_from("<i", blob, pos)[0]
                kind, value = _TYPE_CODES[code], blob[pos + 4:pos + 4 + max(0, length)]
            elif code >= 0x40:
                kind = types[code - 0x40] if code - 0x40 < len(types) else "user#{0}".format(code)
                value = blob[pos:end]   # BinaryFormatter-serialised object (images, icons ...)
            else:
                kind, value = _TYPE_CODES.get(code, "code#{0}".format(code)), blob[pos:end]
        except (struct.error, ValueError, IndexError):
            continue
        out.append({"name": name, "type": kind.split(",")[0], "data": value})
    return out
