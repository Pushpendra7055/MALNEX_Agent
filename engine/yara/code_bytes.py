"""Instruction bytes with keep-masks for YARA code patterns, from capstone (native) or the IL (.NET).

Native: the masking policy is the vendored ``yara_bytes.instruction_keep_mask``; only the operand / field
offsets come from capstone instead of IDA. IL: opcodes stay, metadata tokens become ``??`` (they are row
numbers, which change with every build), and short branches follow the generalisation level.
"""

from __future__ import annotations

import struct
from types import SimpleNamespace
from typing import Any, Iterable, List, Optional, Sequence, Tuple

from capstone import x86 as cs_x86

from engine.ghidra import ida_shim
from ida_ai_malware_analyst_plugin.analysis import dotnet_meta
from ida_ai_malware_analyst_plugin.analysis.yara_rule import CodeSource, InstructionBytes
from ida_ai_malware_analyst_plugin.ida.yara_bytes import MAX_FUNCTION_INSTRUCTIONS, instruction_keep_mask

_TYPES = SimpleNamespace(o_mem=ida_shim.O_MEM, o_displ=ida_shim.O_DISPL, o_imm=ida_shim.O_IMM,
                         o_near=ida_shim.O_NEAR, o_far=ida_shim.O_FAR)
_STACK = {"esp": 4, "rsp": 4, "ebp": 5, "rbp": 5}


def image_ranges(db: ida_shim.GhidraDb) -> Tuple[Tuple[int, int], ...]:
    return tuple((item.start_ea, item.end_ea) for item in db.segments)


def native_operands(db: ida_shim.GhidraDb, ea: int) -> List[Tuple[int, ...]]:
    """``(type, offb, offo, addr, value, reg)`` per operand, as the vendored mask function expects."""
    decoded = db.insn(ea)
    if decoded is None:
        return []
    output = []
    for op, shown in zip(decoded.operands, db.operands(ea)):
        offb = addr = value = reg = 0
        if op.type == cs_x86.X86_OP_IMM:
            offb, value = int(decoded.imm_offset), shown.value
        elif op.type == cs_x86.X86_OP_MEM:
            offb, addr = int(decoded.disp_offset), shown.value
            reg = _STACK.get(decoded.reg_name(op.mem.base).lower(), 0) if op.mem.base else 0
        output.append((shown.kind, offb, 0, addr, value, reg))
    return output


def native_source(db: ida_shim.GhidraDb, address: int, role: str, why: str, focus: Sequence[int] = (),
                  level: str = "balanced", ranges: Optional[Sequence[Tuple[int, int]]] = None) -> Optional[CodeSource]:
    function = db.func_at(address)
    if function is None:
        return None
    image = tuple(ranges) if ranges is not None else image_ranges(db)
    items: List[InstructionBytes] = []
    for ea in db.func_items(function.start_ea)[:MAX_FUNCTION_INSTRUCTIONS]:
        decoded = db.insn(ea)
        if decoded is None:
            continue
        # implicit operands (e.g. shl eax,1) have no field: offb 0 on an immediate would blank the opcode tail
        operands = [op for op in native_operands(db, ea) if op[1] or op[0] in (_TYPES.o_mem, _TYPES.o_near, _TYPES.o_far)]
        keep = instruction_keep_mask(decoded.size, operands, _TYPES, image, level)
        items.append(InstructionBytes(ea, bytes(decoded.bytes), keep, db.disasm(ea)))
    if not items:
        return None
    name = db.names.get(function.start_ea) or "sub_{0:X}".format(function.start_ea)
    return CodeSource(function.start_ea, name, role, why, tuple(items), tuple(int(item) for item in focus))


# -- IL ------------------------------------------------------------------------------------------------

_TOKEN_OPS = {0x27, 0x28, 0x29, 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x79, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80,
              0x81, 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5, 0xC2, 0xC6, 0xD0}
_TOKEN_OPS2 = {0x06, 0x07, 0x15, 0x16, 0x1C}


def il_instructions(code: bytes, base: int, level: str = "balanced") -> List[InstructionBytes]:
    items: List[InstructionBytes] = []
    pos = 0
    while pos < len(code):
        start = pos
        op = code[pos]
        pos += 1
        text = "il_{0:02x}".format(op)
        blank = False
        if op == 0xFE and pos < len(code):
            op2 = code[pos]
            pos += 1
            size = dotnet_meta._OPERAND2.get(op2, 0)
            blank = op2 in _TOKEN_OPS2
            text = "il_fe{0:02x}".format(op2)
            head = 2
        else:
            size = dotnet_meta._OPERAND1.get(op, 0)
            head = 1
            if size is None:   # switch: the table is all branch offsets
                if pos + 4 > len(code):
                    break
                size = 4 + 4 * struct.unpack_from("<I", code, pos)[0]
                blank = True
            elif op in _TOKEN_OPS or 0x38 <= op <= 0x44 or op == 0xDD:
                blank = True
            elif (0x2B <= op <= 0x37 or op == 0xDE) and level in ("balanced", "broad"):
                blank = True
            elif op == 0x20 and level == "broad":
                blank = True
        pos += size
        if pos > len(code):
            break
        keep = tuple([True] * head + [not blank] * size)
        items.append(InstructionBytes(base + start, code[start:pos], keep, text))
    return items


def il_sources(data: bytes, wanted: Iterable[Tuple[str, str, str]], level: str = "balanced") -> List[CodeSource]:
    """``wanted``: (``Type::Method``, role, why). ``address`` of the sources is the file offset of the IL."""
    sections, clr = dotnet_meta.clr_header(data)
    md = dotnet_meta.parse_metadata(data, dotnet_meta._rva_to_off(clr["metadata_rva"], sections), clr["metadata_size"])
    typedefs, methods = md.rows("TypeDef"), md.rows("MethodDef")
    plan = {name: (role, why) for name, role, why in wanted}
    output: List[CodeSource] = []
    for index, row in enumerate(typedefs):
        end = typedefs[index + 1]["MethodList"] if index + 1 < len(typedefs) else len(methods) + 1
        space = md.string(row["Namespace"])
        owner = (space + "." if space else "") + md.string(row["Name"])
        for number in range(row["MethodList"], min(end, len(methods) + 1)):
            method = methods[number - 1]
            name = "{0}::{1}".format(owner, md.string(method["Name"]))
            if name not in plan or not method["RVA"] or method["ImplFlags"] & 3:
                continue
            try:
                offset = dotnet_meta._rva_to_off(method["RVA"], sections)
                code = dotnet_meta.method_body(data, offset)
            except (dotnet_meta.DotNetError, IndexError, struct.error):
                continue
            header = 1 if data[offset] & 3 == 2 else (struct.unpack_from("<H", data, offset)[0] >> 12) * 4
            items = il_instructions(code, offset + header, level)[:MAX_FUNCTION_INSTRUCTIONS]
            if items:
                role, why = plan[name]
                output.append(CodeSource(offset, name, role, why, tuple(items)))
    return output