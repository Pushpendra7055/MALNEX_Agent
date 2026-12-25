"""``ghidra_raw.json`` for a pure-IL assembly, built from the PE headers and the CLI metadata (no Ghidra run).

Ghidra adds nothing for such files: it lists the methods without instructions and disassembles only the
``jmp [_CorExeMain]`` stub. The JSON written here has the same shape, so ``ida_shim.GhidraDb`` and
``local_triage.run`` are used unchanged. Mixed-mode, ReadyToRun and native-body assemblies return ``None``:
they hold machine code and must go to Ghidra.
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pefile

from engine.dotnet import il
from ida_ai_malware_analyst_plugin.analysis import dotnet_meta as dm

FORMAT_VERSION = 1
MAX_STRINGS = 5000
_WIDE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00){5,}")


def native_code_reason(data: bytes, module: Optional[il.Module] = None) -> str:
    """Why this assembly needs a disassembler; ``""`` for pure IL."""
    try:
        sections, clr = dm.clr_header(data)
        header = dm._rva_to_off(_clr_rva(data), sections)
        native_rva, native_size = struct.unpack_from("<II", data, header + 64)
    except (dm.DotNetError, struct.error, IndexError) as exc:
        return "CLR header not readable: {0}".format(exc)
    if native_rva or native_size:
        return "ReadyToRun / NGEN image: carries native code next to the IL"
    if not clr["flags"] & 1:
        return "ILONLY flag not set: mixed-mode assembly"
    if clr["flags"] & 0x10:
        return "native entry point"
    module = module or il.Module(data)
    if module.native_bodies:
        return "{0} method(s) with native bodies".format(module.native_bodies)
    if module.bad_bodies:
        return "{0} method bodies are not valid IL".format(module.bad_bodies)
    if module.truncated:
        return "too many methods for the metadata overview"
    return ""


def _clr_rva(data: bytes) -> int:
    opt, _sections = dm._sections(data)
    magic = struct.unpack_from("<H", data, opt)[0]
    return struct.unpack_from("<I", data, opt + (96 if magic == 0x10B else 112) + 14 * 8)[0]


def _entry_stub(pe: pefile.PE, base: int, slots: Dict[int, str]) -> Optional[Tuple[int, int, int, str]]:
    """(address, size, IAT slot, import) of the ``jmp [mscoree!_CorExeMain]`` stub; anything else is not a stub."""
    rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    if not rva:
        return None
    code = pe.get_data(rva, 7)
    if code[:2] == b"\xff\x25" and int(pe.FILE_HEADER.Machine) == 0x14C:
        slot = struct.unpack_from("<I", code, 2)[0]
        return (base + rva, 6, slot, slots[slot]) if slot in slots else None
    return None


def build(sample: Path, out_path: Path) -> Optional[Path]:
    """Write a Ghidra-export-compatible JSON and return its path; ``None``: use Ghidra for this file."""
    data = Path(sample).read_bytes()
    try:
        module = il.Module(data)
    except Exception:
        return None
    if native_code_reason(data, module):
        return None
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                               pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]])
    except pefile.PEFormatError:
        return None
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    machine = int(pe.FILE_HEADER.Machine)
    is64 = int(pe.OPTIONAL_HEADER.Magic) == 0x20B
    slots = {int(item.address): item.name.decode("ascii", "replace") if item.name else "ordinal_{0}".format(item.ordinal)
             for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [] for item in entry.imports}
    stub = _entry_stub(pe, base, slots)
    if machine not in (0x14C, 0x8664) or getattr(pe, "DIRECTORY_ENTRY_TLS", None) is not None or (
            int(pe.OPTIONAL_HEADER.AddressOfEntryPoint) and stub is None):
        # native code runs before / beside the managed entry (or a machine type the shim does not know)
        return None

    align = max(1, int(pe.OPTIONAL_HEADER.SectionAlignment))
    blocks: List[Dict[str, Any]] = [{"name": "Headers", "start": base, "end": base + int(pe.OPTIONAL_HEADER.SizeOfHeaders),
                                     "read": True, "write": False, "execute": False, "initialized": True}]
    for section in pe.sections:
        size = max(int(section.Misc_VirtualSize), int(section.SizeOfRawData))
        size = (size + align - 1) // align * align
        flags = int(section.Characteristics)
        blocks.append({"name": section.Name.rstrip(b"\0").decode("ascii", "replace"), "start": base + int(section.VirtualAddress),
                       "end": base + int(section.VirtualAddress) + size, "read": bool(flags & 0x40000000),
                       "write": bool(flags & 0x80000000), "execute": bool(flags & 0x20000000),
                       "initialized": bool(section.SizeOfRawData)})

    def address(offset: int) -> int:
        rva = pe.get_rva_from_offset(offset)
        return base + int(rva if rva is not None else offset)

    functions: List[Dict[str, Any]] = []
    named: Dict[str, str] = {}
    seen = set()
    for method in module.methods.values():
        entry = address(method.offset)
        if entry in seen or not method.size:   # shared bodies: one entry
            continue
        seen.add(entry)
        name = method.name or "method_{0}".format(method.index)
        named[str(entry)] = name
        functions.append({"entry": entry, "name": name, "end": entry + method.size, "thunk": False, "thunk_target": "",
                          "library": False, "xrefs_to": 0, "heads": []})
    entries, references = [], []
    if stub is not None:
        ea, size, slot, target = stub
        functions.append({"entry": ea, "name": "start", "end": ea + size, "thunk": True, "thunk_target": target,
                          "library": False, "xrefs_to": 1, "heads": [ea]})
        named[str(ea)] = "entry"
        entries.append({"address": ea, "name": "entry"})
        references.append([ea, slot, "d"])
    functions.sort(key=lambda item: item["entry"])

    # Text outside the managed heaps (version information, manifest); #US strings are assessed from the IL.
    strings: List[Dict[str, Any]] = []
    for section in pe.sections:
        if section.Name.rstrip(b"\0") != b".rsrc":
            continue
        start = int(section.PointerToRawData)
        for match in _WIDE.finditer(data, start, start + int(section.SizeOfRawData)):
            strings.append({"address": address(match.start()), "value": match.group().decode("utf-16-le")})
            if len(strings) >= MAX_STRINGS:
                break
    raw = {
        "format_version": FORMAT_VERSION, "sample": str(sample), "source": "dotnet-metadata",
        "program": {"name": Path(sample).name, "language_id": "x86:LE:{0}:default".format(64 if is64 else 32), "processor": "x86",
                    "bitness": 64 if is64 else 32, "image_base": base, "executable_format": "Portable Executable (PE)",
                    "compiler": "windows"},
        "analysis": {"seconds": 0.0, "log": "built from CLI metadata; Ghidra not run (pure IL)", "reused_project": False},
        "blocks": blocks, "entry_points": entries, "functions": functions, "references": references,
        "strings": strings, "named": named,
        "counts": {"functions": len(functions), "instructions": len(references), "references": len(references), "strings": len(strings)},
    }
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(raw, separators=(",", ":")), encoding="utf-8")
    return out_path
