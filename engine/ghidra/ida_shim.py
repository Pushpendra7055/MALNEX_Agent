"""A read-only, IDA-shaped API backed by a Ghidra export and capstone.

The vendored plugin adapters (``ida/triage_data``, ``ida/code_reader``,
``ida/binary_stats``) talk to IDA through an ``IdaModules`` bundle plus a few
direct ``import ida_bytes`` / ``ida_segment`` / ``ida_ida`` calls. This module
provides those names from:

* ``ghidra_raw.json`` (``export_overview.py``): functions, instruction heads,
  references, strings, symbols, memory blocks, entry points;
* the sample file via ``pefile``: mapped image bytes, imports (IAT slots), TLS;
* ``capstone``: instruction text and operand types / values, rendered the way
  IDA prints them (``mov     eax, [ebp-2Ch]``, ``30h``, ``loc_``/``sub_`` targets).

Nothing is written anywhere; no sample code runs.
"""

from __future__ import annotations

import bisect
import itertools
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

import capstone
from capstone import x86 as cs_x86
import pefile

BADADDR = 0xFFFFFFFFFFFFFFFF
FUNC_LIB = 0x4
FUNC_THUNK = 0x80
SEGPERM_EXEC, SEGPERM_WRITE, SEGPERM_READ = 1, 2, 4
O_VOID, O_REG, O_MEM, O_PHRASE, O_DISPL, O_IMM, O_FAR, O_NEAR = 0, 1, 2, 3, 4, 5, 6, 7

_IDA_MNEMONICS = {
    "je": "jz", "jne": "jnz", "jae": "jnb", "jnae": "jb", "jnbe": "ja", "jnge": "jl", "jnle": "jg",
    "cmove": "cmovz", "cmovne": "cmovnz", "cmovae": "cmovnb", "sete": "setz", "setne": "setnz",
    "setae": "setnb", "movabs": "mov", "ret": "retn",
}
_SIZE_NAMES = {1: "byte", 2: "word", 4: "dword", 6: "fword", 8: "qword", 10: "tbyte", 16: "xmmword", 32: "ymmword"}
_JUMPS = {"jmp", "call"} | {m for m in ("ja jae jb jbe jc jcxz jecxz jrcxz je jg jge jl jle jna jnae jnb jnbe jnc jne jng "
                                         "jnge jnl jnle jno jnp jns jnz jo jp jpe jpo js jz loop loope loopne").split()}


def ida_number(value: int) -> str:
    """IDA's number style: 0-9 decimal, otherwise upper-case hex with an ``h`` suffix (``0F0h``)."""
    if 0 <= value < 10:
        return str(value)
    text = "{0:X}h".format(value)
    return "0" + text if text[0] in "ABCDEF" else text


@dataclass(frozen=True)
class FuncT:
    start_ea: int
    end_ea: int
    flags: int


@dataclass(frozen=True)
class Xref:
    frm: int
    to: int
    type: int
    iscode: bool


@dataclass(frozen=True)
class SegmentT:
    start_ea: int
    end_ea: int
    perm: int
    name: str


class _String:
    __slots__ = ("ea", "_value", "length")

    def __init__(self, ea: int, value: str) -> None:
        self.ea, self._value, self.length = ea, value, len(value)

    def __str__(self) -> str:
        return self._value


@dataclass(frozen=True)
class Operand:
    kind: int
    value: int
    text: str


#: Decoded Capstone instructions kept at once, and memoised operand lists / disassembly lines (both small).
INSN_CACHE_MAX = 60000
TEXT_CACHE_MAX = 400000


def _bounded_put(cache: Dict[int, Any], key: int, value: Any, limit: int) -> None:
    """Insert, dropping the oldest entries (dicts keep insertion order) once ``limit`` is reached."""
    if len(cache) >= limit:
        for old in list(itertools.islice(cache, max(1, limit // 10))):
            del cache[old]
    cache[key] = value


class GhidraDb:
    """Everything the shim serves, loaded once per sample."""

    def __init__(self, raw_path: Path, sample_path: Path) -> None:
        raw = json.loads(Path(raw_path).read_text(encoding="utf-8"))
        self.raw = raw
        self.sample_path = Path(sample_path)
        self.program = raw["program"]
        self.bits = 64 if int(self.program.get("bitness", 32)) == 64 else 32
        self.image_base = int(self.program["image_base"])

        self.pe = pefile.PE(str(sample_path), fast_load=True)
        self.pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        ])
        pe_base = int(self.pe.OPTIONAL_HEADER.ImageBase)
        self._image = self.pe.get_memory_mapped_image(ImageBase=pe_base)
        self._image_start = pe_base
        self.file_size = self.sample_path.stat().st_size

        # functions
        self.functions: Dict[int, dict] = {}
        self._head_owner: Dict[int, int] = {}
        for item in raw["functions"]:
            entry = int(item["entry"])
            self.functions[entry] = item
            for head in item["heads"]:
                self._head_owner.setdefault(int(head), entry)
        self.function_starts = sorted(self.functions)
        self.heads = sorted(self._head_owner)

        # references
        self.refs_from: Dict[int, List[Tuple[int, str]]] = {}
        self.refs_to: Dict[int, List[Tuple[int, str]]] = {}
        for source, target, kind in raw["references"]:
            self.refs_from.setdefault(int(source), []).append((int(target), kind))
            self.refs_to.setdefault(int(target), []).append((int(source), kind))

        # imports from the PE itself (IAT slot = IDA's import address)
        self.import_modules: List[Tuple[str, List[Tuple[int, Optional[str], int]]]] = []
        self.import_names: Dict[int, str] = {}
        for descriptor in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = descriptor.dll.decode("ascii", "replace") if descriptor.dll else "unknown"
            dll = dll.rsplit(".", 1)[0] if dll.lower().endswith(".dll") else dll
            entries = []
            for imp in descriptor.imports:
                name = imp.name.decode("ascii", "replace") if imp.name else None
                entries.append((int(imp.address), name, int(imp.ordinal or 0)))
                self.import_names[int(imp.address)] = name or "{0}_{1}".format(dll, imp.ordinal)
            self.import_modules.append((dll, entries))

        # names
        self.names: Dict[int, str] = {int(k): v for k, v in raw.get("named", {}).items()}
        for address, name in self.import_names.items():
            self.names[address] = name
        for entry, item in self.functions.items():
            self.names[entry] = item["name"]
        self._by_name: Dict[str, int] = {}
        for address, name in self.names.items():
            self._by_name.setdefault(name, address)

        # segments (IDA does not load the PE header by default)
        self.segments: List[SegmentT] = []
        for block in raw["blocks"]:
            if block["name"].lower() == "headers":
                continue
            perm = (SEGPERM_EXEC if block["execute"] else 0) | (SEGPERM_WRITE if block["write"] else 0) | (
                SEGPERM_READ if block["read"] else 0)
            self.segments.append(SegmentT(int(block["start"]), int(block["end"]), perm, block["name"]))
        self.segments.sort(key=lambda item: item.start_ea)
        self._segment_starts = [item.start_ea for item in self.segments]

        # entry points (+ TLS callbacks, which IDA lists as entries)
        self.entries: List[Tuple[int, str, int]] = []
        for index, item in enumerate(raw["entry_points"]):
            name = "start" if item["name"] == "entry" else (item["name"] or "entry_{0:X}".format(item["address"]))
            self.entries.append((int(item["address"]), name, index + 1))
        for index, callback in enumerate(self._tls_callbacks()):
            self.entries.append((callback, "TlsCallback_{0}".format(index), 0x10000 + index))
            self.names.setdefault(callback, "TlsCallback_{0}".format(index))

        self.strings = [_String(int(item["address"]), item["value"]) for item in raw["strings"]]

        self._md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if self.bits == 64 else capstone.CS_MODE_32)
        self._md.detail = True
        # Bounded: a Capstone instruction with operand detail is a few KB; caching every one of a 2M-instruction program
        # made the process page (local verdict 300 s -> 3300 s). Operands and text are memoised separately (small).
        self._insn_cache: Dict[int, Optional[object]] = {}
        self._ops_cache: Dict[int, List[Operand]] = {}
        self._text_cache: Dict[int, str] = {}

    # -- bytes -------------------------------------------------------------
    def get_bytes(self, ea: int, size: int) -> Optional[bytes]:
        offset = ea - self._image_start
        if size <= 0 or offset < 0 or offset >= len(self._image):
            return None
        return bytes(self._image[offset:offset + size])

    def is_loaded(self, ea: int) -> bool:
        return 0 <= ea - self._image_start < len(self._image)

    def _tls_callbacks(self) -> List[int]:
        tls = getattr(self.pe, "DIRECTORY_ENTRY_TLS", None)
        if tls is None:
            return []
        pointer = int(tls.struct.AddressOfCallBacks or 0)
        width = 8 if self.bits == 64 else 4
        output: List[int] = []
        while pointer and len(output) < 32:
            data = self.get_bytes(pointer, width)
            if not data or len(data) < width:
                break
            value = int.from_bytes(data, "little")
            if not value:
                break
            output.append(value)
            pointer += width
        return output

    def file_offset_to_ea(self, offset: int) -> Optional[int]:
        try:
            rva = self.pe.get_rva_from_offset(int(offset))
        except Exception:
            return None
        return None if rva is None else self._image_start + int(rva)

    # -- functions ---------------------------------------------------------
    def func_at(self, ea: int) -> Optional[FuncT]:
        owner = self._head_owner.get(ea)
        if owner is None:
            index = bisect.bisect_right(self.function_starts, ea) - 1
            if index < 0:
                return None
            candidate = self.function_starts[index]
            if not candidate <= ea < int(self.functions[candidate]["end"]):
                return None
            owner = candidate
        item = self.functions[owner]
        flags = (FUNC_LIB if item.get("library") else 0) | (FUNC_THUNK if item.get("thunk") else 0)
        return FuncT(owner, int(item["end"]), flags)

    def linked_imports(self, ea: int) -> Tuple[Tuple[str, str, bool], ...]:
        """``(api, via, direct)`` for the APIs a function reaches through library code (``engine.analysis.libid``);
        ``direct``: a jump stub to the import. Not an IDA call: the vendored triage reads it when present."""
        item = self.functions.get(int(ea)) or {}
        return tuple((str(x.get("api") or ""), str(x.get("via") or ""), bool(x.get("direct")))
                     for x in item.get("linked_apis") or () if x.get("api"))

    def func_items(self, ea: int) -> List[int]:
        function = self.func_at(ea)
        return [int(head) for head in self.functions[function.start_ea]["heads"]] if function else []

    # -- instructions ------------------------------------------------------
    def insn(self, ea: int):
        if ea in self._insn_cache:
            return self._insn_cache[ea]
        code = self.get_bytes(ea, 16) or b""
        decoded = next(self._md.disasm(code, ea, 1), None) if code else None
        _bounded_put(self._insn_cache, ea, decoded, INSN_CACHE_MAX)
        return decoded

    def _label(self, target: int, size: int = 0) -> str:
        name = self.names.get(target)
        if name:
            return name
        if target in self.functions:
            return "sub_{0:X}".format(target)
        if target in self._head_owner:
            return "loc_{0:X}".format(target)
        return "{0}_{1:X}".format(_SIZE_NAMES.get(size, "unk") if size in (1, 2, 4, 8) else "unk", target)

    def operands(self, ea: int) -> List[Operand]:
        cached = self._ops_cache.get(ea)
        if cached is not None:
            return cached
        output = self._operands(ea)
        _bounded_put(self._ops_cache, ea, output, TEXT_CACHE_MAX)
        return output

    def _operands(self, ea: int) -> List[Operand]:
        decoded = self.insn(ea)
        if decoded is None:
            return []
        mnemonic = decoded.mnemonic.lower()
        regs_in_insn = [op for op in decoded.operands if op.type == cs_x86.X86_OP_REG]
        output: List[Operand] = []
        for op in decoded.operands:
            if op.type == cs_x86.X86_OP_REG:
                output.append(Operand(O_REG, int(op.reg), decoded.reg_name(op.reg).lower()))
            elif op.type == cs_x86.X86_OP_IMM:
                width = max(1, int(op.size or (8 if self.bits == 64 else 4)))
                value = int(op.imm) & ((1 << (8 * width)) - 1)
                if mnemonic in _JUMPS:
                    prefix = "short " if mnemonic != "call" and decoded.size == 2 else ""
                    output.append(Operand(O_NEAR, value, prefix + self._label(value)))
                else:
                    output.append(Operand(O_IMM, value, ida_number(value)))
            elif op.type == cs_x86.X86_OP_MEM:
                output.append(self._memory_operand(decoded, op, mnemonic, bool(regs_in_insn)))
        return output

    def _memory_operand(self, decoded, op, mnemonic: str, has_reg: bool) -> Operand:
        mem = op.mem
        size = int(op.size or 0)
        segment = decoded.reg_name(mem.segment).lower() if mem.segment else ""
        base = decoded.reg_name(mem.base).lower() if mem.base else ""
        index = decoded.reg_name(mem.index).lower() if mem.index else ""
        disp = int(mem.disp)
        need_ptr = (not has_reg) or mnemonic in ("movzx", "movsx", "movsxd") or size not in (
            4 if self.bits == 32 else 8, 0)
        ptr = "{0} ptr ".format(_SIZE_NAMES[size]) if need_ptr and size in _SIZE_NAMES else ""
        if base == "rip":
            target = (decoded.address + decoded.size + disp) & BADADDR
            label = self._label(target, size)
            if mnemonic == "lea":
                return Operand(O_MEM, target, label)
            return Operand(O_MEM, target, "{0}cs:{1}".format(ptr, label))
        if not base and not index:
            target = disp & (BADADDR if self.bits == 64 else 0xFFFFFFFF)
            if segment in ("fs", "gs"):
                large = "large " if self.bits == 32 else ""
                return Operand(O_MEM, target, "{0}{1}{2}:{3}".format(ptr, large, segment, ida_number(target)))
            label = self._label(target, size)
            seg = "ds:" if mnemonic != "lea" and self.bits == 32 and target not in self.names else ""
            return Operand(O_MEM, target, "{0}{1}{2}".format(ptr, seg, label))
        inner = base
        if index:
            inner += ("+" if inner else "") + index + ("*{0}".format(mem.scale) if mem.scale > 1 else "")
        if disp:
            inner += ("-" if disp < 0 else "+") + ida_number(abs(disp))
        seg = segment + ":" if segment and segment not in ("ds", "ss") else ""
        kind = O_DISPL if disp else O_PHRASE
        value = disp & ((1 << self.bits) - 1)
        return Operand(kind, value, "{0}{1}[{2}]".format(ptr, seg, inner))

    def disasm(self, ea: int) -> str:
        cached = self._text_cache.get(ea)
        if cached is not None:
            return cached
        text = self._disasm(ea)
        _bounded_put(self._text_cache, ea, text, TEXT_CACHE_MAX)
        return text

    def _disasm(self, ea: int) -> str:
        decoded = self.insn(ea)
        if decoded is None:
            return ""
        mnemonic = decoded.mnemonic.lower()
        prefix = ""
        if " " in mnemonic:  # "rep stosb", "lock xadd"
            prefix, mnemonic = mnemonic.rsplit(" ", 1)
            prefix += " "
        shown = prefix + _IDA_MNEMONICS.get(mnemonic, mnemonic)
        operands = ", ".join(item.text for item in self.operands(ea))
        return (shown.ljust(7) + " " + operands).rstrip() if operands else shown

    def next_head(self, ea: int, limit: int) -> int:
        index = bisect.bisect_right(self.heads, ea)
        if index < len(self.heads) and self.heads[index] < limit:
            return self.heads[index]
        decoded = self.insn(ea)
        following = ea + (decoded.size if decoded is not None else 1)
        return following if following < limit else BADADDR

    # -- xrefs -------------------------------------------------------------
    def xrefs_from(self, ea: int) -> List[Xref]:
        return [Xref(ea, target, 0, kind != "d") for target, kind in self.refs_from.get(ea, ())]

    def xrefs_to(self, ea: int) -> List[Xref]:
        return [Xref(source, ea, 0, kind != "d") for source, kind in self.refs_to.get(ea, ())]

    # -- segments ----------------------------------------------------------
    def segment_at(self, ea: int) -> Optional[SegmentT]:
        index = bisect.bisect_right(self._segment_starts, ea) - 1
        if index < 0:
            return None
        segment = self.segments[index]
        return segment if segment.start_ea <= ea < segment.end_ea else None

    def processor(self) -> str:
        processor = str(self.program.get("processor", "")).lower()
        return "metapc" if processor in ("x86", "x86-64", "x86_64") else processor

    def file_type_name(self) -> str:
        machine = int(self.pe.FILE_HEADER.Machine)
        kind = "AMD64" if machine == 0x8664 else ("80386" if machine == 0x14C else hex(machine))
        return "Portable executable for {0} (PE)".format(kind)


def build_modules(db: GhidraDb) -> Dict[str, SimpleNamespace]:
    """IDA module stand-ins keyed by module name."""
    is64 = db.bits == 64

    def get_func(ea: int) -> Optional[FuncT]:
        return db.func_at(int(ea))

    def get_name(ea: int) -> str:
        return db.names.get(int(ea), "")

    def get_name_ea(_from: int, name: str) -> int:
        return db._by_name.get(name, BADADDR)

    def enum_import_names(index: int, callback) -> int:
        for address, name, ordinal in db.import_modules[index][1]:
            if callback(address, name, ordinal) is False:
                return 0
        return 1

    def get_operand_type(ea: int, n: int) -> int:
        operands = db.operands(int(ea))
        return operands[n].kind if 0 <= n < len(operands) else O_VOID

    def get_operand_value(ea: int, n: int) -> int:
        operands = db.operands(int(ea))
        return operands[n].value if 0 <= n < len(operands) else -1

    def print_operand(ea: int, n: int) -> str:
        operands = db.operands(int(ea))
        return operands[n].text if 0 <= n < len(operands) else ""

    def print_insn_mnem(ea: int) -> str:
        decoded = db.insn(int(ea))
        return _IDA_MNEMONICS.get(decoded.mnemonic.lower(), decoded.mnemonic.lower()) if decoded else ""

    def get_item_size(ea: int) -> int:
        decoded = db.insn(int(ea))
        return decoded.size if decoded else 1

    def heads(start: int, end: int) -> Iterator[int]:
        index = bisect.bisect_left(db.heads, start)
        while index < len(db.heads) and db.heads[index] < end:
            yield db.heads[index]
            index += 1

    def word(ea: int, size: int) -> int:
        data = db.get_bytes(int(ea), size)
        return int.from_bytes(data, "little") if data and len(data) == size else 0

    def getseg(ea: int) -> Optional[SegmentT]:
        return db.segment_at(int(ea))

    def get_next_seg(ea: int) -> Optional[SegmentT]:
        index = bisect.bisect_right(db._segment_starts, int(ea))
        return db.segments[index] if index < len(db.segments) else None

    idaapi = SimpleNamespace(
        BADADDR=BADADDR,
        get_file_type_name=db.file_type_name,
        inf_is_64bit=lambda: is64,
    )
    ida_funcs = SimpleNamespace(get_func=get_func, FUNC_LIB=FUNC_LIB, FUNC_THUNK=FUNC_THUNK, linked_imports=db.linked_imports,
                                get_func_name=lambda ea: get_name(get_func(ea).start_ea) if get_func(ea) else "")
    ida_name = SimpleNamespace(get_name=get_name, get_name_ea=get_name_ea)
    idautils = SimpleNamespace(
        Functions=lambda start=0, end=BADADDR: iter([ea for ea in db.function_starts if start <= ea < end]),
        FuncItems=lambda ea: iter(db.func_items(int(ea))),
        XrefsFrom=lambda ea, flags=0: iter(db.xrefs_from(int(ea))),
        XrefsTo=lambda ea, flags=0: iter(db.xrefs_to(int(ea))),
        Strings=lambda: iter(db.strings),
        Segments=lambda: iter(db._segment_starts),
        Heads=heads,
    )
    idc = SimpleNamespace(
        BADADDR=BADADDR,
        GetDisasm=lambda ea: db.disasm(int(ea)),
        generate_disasm_line=lambda ea, flags=0: db.disasm(int(ea)),
        print_insn_mnem=print_insn_mnem,
        print_operand=print_operand,
        get_operand_type=get_operand_type,
        get_operand_value=get_operand_value,
        next_head=lambda ea, limit=BADADDR: db.next_head(int(ea), int(limit)),
        get_item_size=get_item_size,
        o_void=O_VOID, o_reg=O_REG, o_mem=O_MEM, o_phrase=O_PHRASE, o_displ=O_DISPL, o_imm=O_IMM,
        o_far=O_FAR, o_near=O_NEAR,
    )
    ida_bytes = SimpleNamespace(
        get_bytes=lambda ea, size: db.get_bytes(int(ea), int(size)),
        get_byte=lambda ea: word(ea, 1), get_word=lambda ea: word(ea, 2),
        get_dword=lambda ea: word(ea, 4), get_qword=lambda ea: word(ea, 8),
        is_loaded=lambda ea: db.is_loaded(int(ea)),
        get_flags=lambda ea: 1 if int(ea) in db._head_owner else 0,
        is_code=lambda flags: bool(flags & 1),
        get_cmt=lambda ea, repeatable=False: None,
    )
    ida_segment = SimpleNamespace(
        SEGPERM_EXEC=SEGPERM_EXEC, SEGPERM_WRITE=SEGPERM_WRITE, SEGPERM_READ=SEGPERM_READ,
        getseg=getseg,
        get_segm_name=lambda seg: seg.name if seg else "",
        get_segm_class=lambda seg: ("CODE" if seg.perm & SEGPERM_EXEC else "DATA") if seg else "",
        get_segm_qty=lambda: len(db.segments),
        getnseg=lambda index: db.segments[index] if 0 <= index < len(db.segments) else None,
        get_first_seg=lambda: db.segments[0] if db.segments else None,
        get_next_seg=get_next_seg,
    )
    ida_entry = SimpleNamespace(
        get_entry_qty=lambda: len(db.entries),
        get_entry_ordinal=lambda index: db.entries[index][2],
        get_entry=lambda ordinal: next((ea for ea, _n, o in db.entries if o == ordinal), BADADDR),
        get_entry_name=lambda ordinal: next((n for _ea, n, o in db.entries if o == ordinal), ""),
    )
    ida_ida = SimpleNamespace(
        inf_get_procname=db.processor,
        inf_is_64bit=lambda: is64,
        inf_is_32bit_exactly=lambda: not is64,
    )
    ida_nalt = SimpleNamespace(
        get_import_module_qty=lambda: len(db.import_modules),
        get_import_module_name=lambda index: db.import_modules[index][0],
        enum_import_names=enum_import_names,
        retrieve_input_file_size=lambda: db.file_size,
        get_imagebase=lambda: db.image_base,
        get_input_file_path=lambda: str(db.sample_path),
    )
    ida_kernwin = SimpleNamespace(get_screen_ea=lambda: BADADDR)
    ida_loader = SimpleNamespace(get_fileregion_ea=lambda offset: db.file_offset_to_ea(offset) or BADADDR)
    return {
        "idaapi": idaapi, "ida_idaapi": idaapi, "ida_funcs": ida_funcs, "ida_name": ida_name, "idautils": idautils,
        "idc": idc, "ida_bytes": ida_bytes, "ida_segment": ida_segment, "ida_entry": ida_entry, "ida_ida": ida_ida,
        "ida_nalt": ida_nalt, "ida_kernwin": ida_kernwin, "ida_loader": ida_loader,
    }


def install(db: GhidraDb):
    """Register the stand-ins in ``sys.modules`` and return ``(IdaModules, TriageModules)`` for the adapters."""
    from ida_ai_malware_analyst_plugin.ida.compatibility import IdaModules
    from ida_ai_malware_analyst_plugin.ida.triage_data import TriageModules

    modules = build_modules(db)
    sys.modules.update(modules)
    ida = IdaModules(
        kernwin=modules["ida_kernwin"], funcs=modules["ida_funcs"], name=modules["ida_name"],
        idaapi=modules["idaapi"], hexrays=None, idautils=modules["idautils"], idc=modules["idc"],
        bytes=modules["ida_bytes"], nalt=modules["ida_nalt"],
    )
    triage = TriageModules(segment=modules["ida_segment"], entry=modules["ida_entry"], ida=modules["ida_ida"])
    return ida, triage


def function_at_file_offset(db: GhidraDb, offset: int) -> Optional[Tuple[int, str]]:
    ea = db.file_offset_to_ea(offset)
    function = db.func_at(ea) if ea is not None else None
    if function is None:
        return None
    return function.start_ea, db.names.get(function.start_ea, "sub_{0:X}".format(function.start_ea))
