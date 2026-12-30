"""Visual Basic 5/6 binaries (L2): read the VB header and the project structures that MSVBVM60 consumes.

An EXE starts with ``push <VBHeader>; call ThunRTMain`` (``68 xx xx xx xx E8``); an ActiveX DLL / OCX holds the same
header, found by its ``VB5!`` signature. From the header: project name / exe name / description / help file
(offsets from the header), the ProjectInfo (p-code or native: ``lpNativeCode``; the .vbp path), the object table
(forms, modules, classes with their method names) and the external table (``Declare Function x Lib "y"``: the API the
author calls by hand, the main behaviour indicator of a VB6 file). Referenced type libraries / OCX files come from
``*\\G{guid}#...`` reference strings and ``.ocx`` names. Read-only, bounded; nothing is executed.
"""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engine.lang import LangResult, prepender
from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

MAX_DATA = 64 * 1024 * 1024
MAX_OBJECTS = 2000
MAX_EXTERNALS = 4000


class _Pe:
    """Just enough PE to map VAs to file offsets (32-bit images only: VB6 is x86)."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.ok = False
        self.sections: List[Tuple[int, int, int, int]] = []
        self.entry = 0
        self.base = 0
        try:
            if data[:2] != b"MZ":
                return
            pe = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe:pe + 4] != b"PE\x00\x00":
                return
            count = struct.unpack_from("<H", data, pe + 6)[0]
            opt_size = struct.unpack_from("<H", data, pe + 20)[0]
            opt = pe + 24
            if struct.unpack_from("<H", data, opt)[0] != 0x10B:
                return
            self.entry = struct.unpack_from("<I", data, opt + 16)[0]
            self.base = struct.unpack_from("<I", data, opt + 28)[0]
            sec = opt + opt_size
            for i in range(min(count, 96)):
                vsize, va, rsize, raw = struct.unpack_from("<IIII", data, sec + 40 * i + 8)
                self.sections.append((va, max(vsize, rsize), raw, rsize))
            self.ok = True
        except struct.error:
            self.ok = False

    def off(self, va: int) -> int:
        rva = va - self.base
        for sva, size, raw, rsize in self.sections:
            if sva <= rva < sva + size and rva - sva < rsize:
                return raw + rva - sva
        return -1

    def va(self, offset: int) -> int:
        for sva, _size, raw, rsize in self.sections:
            if raw <= offset < raw + rsize:
                return self.base + sva + offset - raw
        return -1

    def u32(self, va: int, add: int = 0) -> Optional[int]:
        off = self.off(va + add)
        if off < 0 or off + 4 > len(self.data):
            return None
        return struct.unpack_from("<I", self.data, off)[0]

    def cstr(self, va: Optional[int], limit: int = 260) -> str:
        if not va:
            return ""
        off = self.off(va)
        if off < 0:
            return ""
        raw = self.data[off:off + limit].split(b"\x00")[0]
        return raw.decode("latin-1") if raw and all(32 <= b < 127 or b >= 0xA0 for b in raw) else ""


def _header(pe: _Pe, data: bytes) -> Tuple[int, str]:
    """(file offset of the VB header, how it was found) or (-1, '')."""
    entry = pe.off(pe.base + pe.entry) if pe.entry else -1
    if entry >= 0 and data[entry:entry + 1] == b"\x68" and data[entry + 5:entry + 6] == b"\xE8":
        va = struct.unpack_from("<I", data, entry + 1)[0]
        off = pe.off(va)
        if off >= 0 and data[off:off + 4] == b"VB5!":
            return off, "entry point: push 0x{0:08X}; call ThunRTMain".format(va)
    pos = data.find(b"VB5!")
    while pos >= 0:
        info = struct.unpack_from("<I", data, pos + 0x30)[0] if pos + 0x68 <= len(data) else 0
        if pe.off(info) >= 0:
            return pos, "VB5! signature at file offset 0x{0:X}".format(pos)
        pos = data.find(b"VB5!", pos + 4)
    return -1, ""


def _hstr(data: bytes, header: int, field: int) -> str:
    rel = struct.unpack_from("<I", data, header + field)[0]
    if not 0 < rel < 0x10000 or header + rel >= len(data):
        return ""
    raw = data[header + rel:header + rel + 260].split(b"\x00")[0]
    return raw.decode("latin-1") if all(32 <= b < 127 or b >= 0xA0 for b in raw) else ""


def _object_kind(flags: int) -> str:
    if flags & 0x80:
        return "form/designer"      # has a GUI (Form, UserControl, UserDocument, designer)
    if flags & 0x02:
        return "class"
    return "module"


#: (label, every API set of which one must match, weight); names compared without the A/W suffix, lower case
COMBOS: Tuple[Tuple[str, Tuple[Tuple[str, ...], ...], int], ...] = (
    ("process hollowing (RunPE)", (("ntunmapviewofsection", "zwunmapviewofsection"), ("writeprocessmemory", "ntwritevirtualmemory"),
                                    ("setthreadcontext", "ntsetcontextthread", "wow64setthreadcontext")), 6),
    ("remote process injection", (("virtualallocex", "ntallocatevirtualmemory"), ("writeprocessmemory", "ntwritevirtualmemory"),
                                   ("createremotethread", "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc")), 6),
    ("in-process shellcode call (RtlMoveMemory + CallWindowProc)", (("rtlmovememory", "copymemory"),
                                                                    ("callwindowproc",)), 4),
    ("in-process shellcode (VirtualAlloc/VirtualProtect + CallWindowProc / thread)", (("virtualalloc", "virtualprotect"),
                                                                                       ("callwindowproc", "createthread", "enumwindows")), 4),
    ("keyboard capture", (("getasynckeystate", "setwindowshookex", "getkeyboardstate"),), 3),
    ("download and execute", (("urldownloadtofile",), ("shellexecute", "winexec", "createprocess")), 3),
    ("anti-debug", (("isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess"),), 2),
)


def _norm(name: str) -> str:
    name = name.lower()
    return name[:-1] if len(name) > 4 and name[-1] in "aw" and not name.endswith(("draw", "show")) else name


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    result = _extract(data, case, facts)
    signal = None
    try:
        signal = prepender.detect(data)
    except Exception as exc:          # the signal is optional: a parser error never drops the VB6 facts
        if result is not None:
            result.facts["prepender_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:160])
    if signal is None:
        return result
    if result is None:
        result = LangResult("vb6", facts={})
    result.facts["prepender"] = signal
    result.findings.append(prepender.finding(signal))
    result.lines.insert(0, "PREPENDER / FILE INFECTOR: " + "; ".join(signal["reasons"]))
    try:
        hosts = prepender.rebuild_host(data)
    except Exception as exc:
        hosts = []
        result.facts["prepender"]["rebuild_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:160])
    for name, blob, recipe in hosts:
        result.children.append((name, blob))
        result.facts["prepender"].setdefault("hosts", []).append(
            {"name": name, "sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob), "recipe": recipe})
        result.lines.insert(1, "victim rebuilt by recipe {0}: {1} bytes, sha256 {2} (triaged as a child)".format(
            recipe["name"], len(blob), hashlib.sha256(blob).hexdigest()))
    result.next_step = ("File infector: the code at the entry point is the infector, not the VB6 program. Analyse the "
                        "infector body (Delphi: delphi-analysis skill) and triage the rebuilt victim separately (usually "
                        "a clean program). " + result.next_step).strip()
    return result


def _extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    data = data[:MAX_DATA]
    if b"VB5!" not in data:
        return None
    pe = _Pe(data)
    if not pe.ok:
        return None
    header, how = _header(pe, data)
    if header < 0 or header + 0x68 > len(data):
        return None
    if not re.search(rb"(?i)msvbvm[56]0|vba6\.dll", data):
        return None     # VB5! in a file that does not use the VB runtime (VBA host, signature data)

    out: Dict[str, Any] = {"header": {"file_offset": header, "va": pe.va(header), "found_by": how}}
    runtime_build = struct.unpack_from("<H", data, header + 4)[0]
    lang_dll = data[header + 6:header + 20].split(b"\x00")[0].decode("latin-1", "replace")
    (lp_sub_main, lp_project_info) = struct.unpack_from("<II", data, header + 0x2C)
    form_count, external_count = struct.unpack_from("<HH", data, header + 0x44)
    out["header"].update(runtime_build=runtime_build, language_dll=lang_dll, sub_main=lp_sub_main or None,
                         form_count=form_count, external_component_count=external_count)
    out["project_description"] = _hstr(data, header, 0x58)
    out["project_exe_name"] = _hstr(data, header, 0x5C)
    out["project_help_file"] = _hstr(data, header, 0x60)
    out["project_name"] = _hstr(data, header, 0x64)

    declares: List[Dict[str, str]] = []
    objects: List[Dict[str, Any]] = []
    other_externals = 0
    info_off = pe.off(lp_project_info)
    if info_off >= 0 and info_off + 0x23C <= len(data):
        version, lp_objects, _null, code_start, code_end, _size, _thread, _seh, native = struct.unpack_from("<9I", data, info_off)
        path = data[info_off + 0x24:info_off + 0x24 + 528]
        path = path.decode("utf-16-le", "replace").split("\x00")[0] if path[1:2] == b"\x00" else path.split(b"\x00")[0].decode("latin-1", "replace")
        ext_table, ext_count = struct.unpack_from("<II", data, info_off + 0x234)
        out["project_info"] = {"version": version, "code_start": code_start, "code_end": code_end, "native_code": native or None,
                               "project_path": path}
        out["compiled_as"] = "native" if native else "p-code"
        for i in range(min(ext_count, MAX_EXTERNALS)):
            kind = pe.u32(ext_table, 8 * i)
            pointer = pe.u32(ext_table, 8 * i + 4)
            if kind is None or pointer is None:
                break
            if kind == 7:
                lib = pe.cstr(pe.u32(pointer, 0))
                func = pe.cstr(pe.u32(pointer, 4))
                if lib or func:
                    declares.append({"lib": lib, "function": func})
            else:
                other_externals += 1
        # object table
        table = lp_objects
        total = pe.u32(table, 0x28)       # u16 fCompileState, u16 wTotalObjects
        array = pe.u32(table, 0x30)
        if total is not None and array is not None:
            total >>= 16
            out["object_table"] = {"objects": total, "project_name": pe.cstr(pe.u32(table, 0x40))}
            for i in range(min(total, MAX_OBJECTS)):
                desc = array + 0x30 * i
                name = pe.cstr(pe.u32(desc, 0x18))
                methods_count = pe.u32(desc, 0x1C) or 0
                methods_ptr = pe.u32(desc, 0x20) or 0
                flags = pe.u32(desc, 0x28) or 0
                methods: List[str] = []
                if methods_ptr and methods_count < 5000:
                    for m in range(min(methods_count, 400)):
                        text = pe.cstr(pe.u32(methods_ptr, 4 * m))
                        if text:
                            methods.append(text)
                objects.append({"name": name, "kind": _object_kind(flags), "type_flags": "0x{0:X}".format(flags),
                                "methods": methods})
    out["objects"] = objects
    out["declares"] = declares
    out["other_externals"] = other_externals
    refs = sorted({m.decode("latin-1") for m in re.findall(rb"\*\\[GA]\{[0-9A-Fa-f-]{36}\}#[^\x00]{1,260}", data)})[:200]
    ocx = sorted({m.decode("latin-1").lower() for m in re.findall(rb"(?i)[\w-]{2,64}\.(?:ocx|tlb|olb)\b", data)})[:200]
    out["references"] = refs
    out["ocx_typelibs"] = ocx

    # findings
    api = {_norm(d["function"]) for d in declares if d["function"]}
    hits: List[Tuple[str, int, List[str]]] = []
    for label, groups, weight in COMBOS:
        matched = []
        for group in groups:
            found = [name for name in group if name in api]
            if not found:
                break
            matched.extend(found)
        else:
            hits.append((label, weight, matched))
    if api & {"setwindowlong", "setwindowlongptr"}:
        # SetWindowLong + CallWindowProc (+ RtlMoveMemory / VirtualAlloc'd asm thunks) is the standard VB6 subclassing idiom
        hits = [(label + " (also the usual VB6 window-subclassing idiom: SetWindowLong present)", 1, matched)
                if "callwindowproc" in matched else (label, weight, matched) for label, weight, matched in hits]
    out["api_indicators"] = [label for label, _w, _m in hits]
    result = LangResult("vb6", facts=out)
    for label, weight, matched in hits:
        result.findings.append(StaticFinding("vb6_declare", "VB6 Declare'd API: {0} ({1})".format(label, ", ".join(matched)),
                                             weight, "VB external table"))
    # lines / strings / next step
    name = out["project_name"] or out.get("object_table", {}).get("project_name", "")
    kinds: Dict[str, int] = {}
    for item in objects:
        kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
    result.lines.append("Visual Basic {0} {1}: project {2!r}{3}, {4} object(s) ({5})".format(
        "6" if b"msvbvm60" in data.lower()[:4 * 1024 * 1024] or runtime_build >= 8000 else "5/6", out.get("compiled_as", "?"),
        name, " exe {0!r}".format(out["project_exe_name"]) if out["project_exe_name"] else "", len(objects),
        ", ".join("{0} {1}".format(v, k) for k, v in sorted(kinds.items())) or "none"))
    if declares:
        result.lines.append("{0} Declare'd API(s): {1}".format(len(declares), ", ".join(
            sorted({"{0}!{1}".format(d["lib"].lower(), d["function"]) for d in declares})[:12])))
    if out.get("project_info", {}).get("project_path"):
        result.lines.append("project path: " + out["project_info"]["project_path"])
    result.strings = ([out[k] for k in ("project_name", "project_exe_name", "project_description", "project_help_file") if out[k]]
                      + [o["name"] for o in objects if o["name"]] + [m for o in objects for m in o["methods"]]
                      + ["{0}!{1}".format(d["lib"], d["function"]) for d in declares] + refs)[:5000]
    if out.get("compiled_as") == "native":
        result.next_step = ("Native-code VB6: load in Ghidra with the VB header at 0x{0:X}; start from the event handlers of the "
                            "forms ({1}) and Sub Main, and the call sites of the Declare'd APIs (their thunks sit in the "
                            "external table). VB Decompiler names the handlers if you need them.").format(
            out["header"]["va"], ", ".join(o["name"] for o in objects if o["kind"] == "form/designer")[:200] or "none")
    else:
        result.next_step = ("P-code VB6: Ghidra/IDA see only the MSVBVM60 interpreter. Use VB Decompiler (or P32Dasm / "
                            "Semi-VB-Decompiler) to read the p-code of the forms, modules and classes listed here; check "
                            "the Declare'd APIs first.")
    return result
