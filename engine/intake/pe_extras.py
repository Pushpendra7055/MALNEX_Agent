"""L0 extras from the analyst's own triage scripts (Desktop\\script: pe_triage.py, tri.py, ahk.py, ico.py).

Adds what the vendored ``pe_static`` does not cover:
* rich-header compiler IDs, PDB path, compile timestamp (input for the toolchain profiles);
* a human-readable ``pe_dump.txt`` (pe_triage.py layout);
* carving of resources into ``extracted\\``: compiled AutoHotkey scripts (ahk.py),
  bytes appended after a PNG's IEND chunk (ico.py) and embedded PE images (MZ).

Everything is read from the file; carved bytes are written as inert data, never run.
"""

from __future__ import annotations

import datetime
import hashlib
import math
import stat
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

import pefile

AHK_MARKERS = (b"; <COMPILER: v", b"#NoEnv", b"#Requires AutoHotkey", b"#SingleInstance")
MAX_CARVE = 64 * 1024 * 1024


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return round(-sum(v / total * math.log2(v / total) for v in Counter(data).values()), 3)


def _resources(pe: pefile.PE) -> Iterator[Tuple[str, str, int, int, bytes]]:
    """(type, name, lang, rva, data) for every resource leaf."""
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if root is None:
        return
    for kind in root.entries:
        type_name = str(kind.name) if kind.name else str(pefile.RESOURCE_TYPE.get(kind.id, kind.id))
        for name in getattr(kind, "directory", None).entries if hasattr(kind, "directory") else []:
            res_name = str(name.name) if name.name else str(name.id)
            for leaf in getattr(name, "directory", None).entries if hasattr(name, "directory") else []:
                struct = leaf.data.struct
                try:
                    data = pe.get_data(struct.OffsetToData, min(struct.Size, MAX_CARVE))
                except Exception:
                    continue
                yield type_name, res_name, int(leaf.id or 0), int(struct.OffsetToData), data


def _png_trailer(data: bytes) -> bytes:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return b""
    end = data.find(b"IEND")
    if end < 0:
        return b""
    tail = data[end + 8:]  # "IEND" + 4-byte CRC
    return tail if tail.strip(b"\x00") else b""


def _is_ahk(type_name: str, res_name: str, data: bytes) -> bool:
    upper = res_name.upper()
    return "AUTOHOTKEY" in upper or upper.startswith(">AHK") or any(marker in data[:4096] for marker in AHK_MARKERS)


def _save(folder: Path, label: str, data: bytes) -> Dict[str, Any]:
    folder.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()
    path = folder / "{0}_{1}.bin".format(label, digest[:12])
    if not path.exists():
        path.write_bytes(data)
        path.chmod(stat.S_IREAD)
    return {"path": str(path), "sha256": digest, "size": len(data), "entropy": entropy(data)}


def analyse(sample: Path, case_dir: Path) -> Dict[str, Any]:
    data = Path(sample).read_bytes()
    try:
        pe = pefile.PE(data=data)
    except pefile.PEFormatError as exc:
        return {"is_pe": False, "error": str(exc)}
    header = pe.FILE_HEADER
    stamp = int(header.TimeDateStamp)
    facts: Dict[str, Any] = {
        "is_pe": True,
        "compile_time_utc": datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).isoformat() if stamp else None,
        "is_dll": bool(header.Characteristics & 0x2000),
        "pdb_paths": [], "rich": [], "extracted": [],
    }
    for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        pdb = getattr(entry.entry, "PdbFileName", None) if entry.entry else None
        if pdb:
            facts["pdb_paths"].append(pdb.rstrip(b"\x00").decode("utf-8", "replace"))
    rich = pe.parse_rich_header()
    if rich:
        values = rich.get("values", [])
        for index in range(0, len(values) - 1, 2):
            comp = int(values[index])
            facts["rich"].append({"product_id": comp >> 16, "build": comp & 0xFFFF, "count": int(values[index + 1])})

    carved = case_dir / "extracted"
    for type_name, res_name, lang, rva, blob in _resources(pe):
        label = "{0}_{1}".format(type_name, "".join(c if c.isalnum() else "_" for c in res_name))[:60]
        if _is_ahk(type_name, res_name, blob):
            facts["extracted"].append({"kind": "autohotkey_script", "resource": label, "rva": rva,
                                       **_save(carved, "ahk_" + label, blob)})
        trailer = _png_trailer(blob)
        if trailer:
            facts["extracted"].append({"kind": "png_trailing_data", "resource": label, "rva": rva,
                                       **_save(carved, "pngtail_" + label, trailer)})
        if blob[:2] == b"MZ" and len(blob) > 0x200:
            facts["extracted"].append({"kind": "embedded_pe", "resource": label, "rva": rva,
                                       **_save(carved, "pe_" + label, blob)})
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "pe_dump.txt").write_text(dump(pe, data, facts), encoding="utf-8")
    return facts


def dump(pe: pefile.PE, data: bytes, facts: Dict[str, Any]) -> str:
    """pe_triage.py-style readable dump."""
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    lines: List[str] = [
        "Machine: {0} Sections: {1} {2}".format(hex(fh.Machine), fh.NumberOfSections, "DLL" if facts["is_dll"] else "EXE"),
        "TimeDateStamp: {0} ({1})".format(fh.TimeDateStamp, facts["compile_time_utc"]),
        "Subsystem: {0} DllChars: {1} ImageBase: {2} EP RVA: {3}".format(
            oh.Subsystem, hex(oh.DllCharacteristics), hex(oh.ImageBase), hex(oh.AddressOfEntryPoint)),
        "Linker: {0}.{1} SizeOfImage: {2}".format(oh.MajorLinkerVersion, oh.MinorLinkerVersion, hex(oh.SizeOfImage)),
        "Imphash: {0}".format(pe.get_imphash()),
        "Overall entropy: {0}".format(entropy(data)),
        "", "== Sections ==",
    ]
    last_end = 0
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("ascii", "replace")
        lines.append("{0:<10} VA={1:08x} VSz={2:08x} Raw={3:08x} RSz={4:08x} Ent={5:.3f} Ch={6:08x}".format(
            name, section.VirtualAddress, section.Misc_VirtualSize, section.PointerToRawData, section.SizeOfRawData,
            entropy(section.get_data()), section.Characteristics))
        last_end = max(last_end, section.PointerToRawData + section.SizeOfRawData)
    overlay = len(data) - last_end
    lines.append("File size: {0} End of last section: {1} Overlay: {2}".format(len(data), last_end, max(0, overlay)))
    if overlay > 0:
        lines.append("Overlay entropy: {0} head: {1}".format(entropy(data[last_end:]), data[last_end:last_end + 32].hex()))
    lines += ["", "== Imports =="]
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        names = [(item.name.decode("ascii", "replace") if item.name else "ord{0}".format(item.ordinal))
                 for item in entry.imports]
        lines.append("{0} ({1}): {2}".format(entry.dll.decode("ascii", "replace"), len(names), ", ".join(names)))
    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or []:
        names = [(item.name.decode("ascii", "replace") if item.name else "ord{0}".format(item.ordinal))
                 for item in entry.imports]
        lines.append("[delay] {0}: {1}".format(entry.dll.decode("ascii", "replace"), ", ".join(names)))
    export = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if export is not None:
        lines += ["", "== Exports =="]
        for symbol in export.symbols[:500]:
            lines.append("  {0} {1} {2}".format(symbol.ordinal, hex(symbol.address),
                                                symbol.name.decode("ascii", "replace") if symbol.name else ""))
    lines += ["", "== Resources =="]
    for type_name, res_name, lang, rva, blob in _resources(pe):
        lines.append("  {0}/{1}/{2} size {3} ent {4} {5}".format(type_name, res_name, lang, len(blob), entropy(blob),
                                                                blob[:16].hex()))
    lines += ["", "== Rich (product_id build count) =="]
    lines += ["  {product_id:5d} {build:6d} {count}".format(**item) for item in facts["rich"]]
    lines += ["", "== Debug ==", *("  PDB " + item for item in facts["pdb_paths"])]
    security = oh.DATA_DIRECTORY[4]
    lines += ["", "TLS: {0}  CLR: {1}  Authenticode dir: {2} size {3}".format(
        bool(oh.DATA_DIRECTORY[9].Size), bool(oh.DATA_DIRECTORY[14].Size), hex(security.VirtualAddress), security.Size)]
    if facts["extracted"]:
        lines += ["", "== Extracted (inert data) =="]
        lines += ["  {kind}: {resource} -> {path}".format(**item) for item in facts["extracted"]]
    return "\n".join(lines) + "\n"
