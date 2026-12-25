"""Read-only IL view of an assembly: every instruction with its operand, methods, fields, static initialisers.

Decoding only. Nothing is loaded, emulated or invoked; other modules match patterns over the lists built here.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis import dotnet_meta as dm

from engine.dotnet import extra

MAX_METHODS = 20000
MAX_TOTAL_IL = 16 * 1024 * 1024

# opcode names used by the matchers; everything else is "op_xx"
_NAMES = {0x14: "ldnull", 0x20: "ldc", 0x21: "ldc", 0x72: "ldstr", 0x28: "call", 0x6F: "callvirt", 0x73: "newobj",
          0x7E: "ldsfld", 0x7F: "ldsflda", 0x80: "stsfld", 0x7B: "ldfld", 0x7D: "stfld", 0xD0: "ldtoken", 0x5A: "mul",
          0x58: "add", 0x59: "sub", 0x61: "xor", 0x62: "shl", 0x63: "shr", 0x64: "shr", 0x5D: "rem", 0x5E: "rem",
          0x5F: "and", 0x66: "not", 0x90: "ldelem", 0x91: "ldelem", 0x93: "ldelem", 0x94: "ldelem", 0x95: "ldelem",
          0x8E: "ldlen", 0x2A: "ret", 0x25: "dup", 0x8D: "newarr"}
_CALLS = ("call", "callvirt", "newobj")


@dataclass(frozen=True)
class Op:
    offset: int            # file offset of the instruction
    name: str
    value: Any = None      # int (ldc / token) or str (ldstr)


@dataclass
class Method:
    index: int
    owner: str
    name: str
    offset: int            # file offset of the first IL byte
    body_offset: int       # file offset of the method header
    size: int
    static: bool
    params: Tuple[str, ...]
    returns: str
    ops: List[Op] = field(default_factory=list)

    @property
    def full(self) -> str:
        return self.owner + "::" + self.name


def _signature_types(blob: bytes) -> Tuple[Tuple[str, ...], str]:
    """Coarse parameter / return types: string, int, bytes, chars, void, var, other."""
    simple = {0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "int", 0x05: "int", 0x06: "int", 0x07: "int", 0x08: "int",
              0x09: "int", 0x0A: "int", 0x0B: "int", 0x0C: "other", 0x0D: "other", 0x0E: "string", 0x1C: "object",
              0x18: "int", 0x19: "int", 0x16: "other"}

    def one(pos: int) -> Tuple[str, int]:
        head = blob[pos]
        if head in simple:
            return simple[head], pos + 1
        if head in (0x10, 0x45, 0x0F):            # byref, pinned, pointer
            _inner, pos = one(pos + 1)
            return "other", pos
        if head in (0x1F, 0x20):                  # custom modifier
            _token, pos = dm._compressed(blob, pos + 1)
            return one(pos)
        if head in (0x11, 0x12):
            _token, pos = dm._compressed(blob, pos + 1)
            return "other", pos
        if head in (0x13, 0x1E):
            _number, pos = dm._compressed(blob, pos + 1)
            return "var", pos
        if head == 0x1D:
            inner, pos = one(pos + 1)
            return {"int": "bytes", "char": "chars"}.get(inner, "other"), pos
        if head == 0x15:                          # generic instance
            _token, pos = dm._compressed(blob, pos + 2)
            count, pos = dm._compressed(blob, pos)
            for _ in range(count):
                _inner, pos = one(pos)
            return "other", pos
        raise dm.DotNetError("unsupported type in signature")

    try:
        pos = 1
        if blob[0] & 0x10:
            _generic, pos = dm._compressed(blob, pos)
        count, pos = dm._compressed(blob, pos)
        returns, pos = one(pos)
        params = []
        for _ in range(min(count, 32)):
            kind, pos = one(pos)
            params.append(kind)
        return tuple(params), returns
    except (IndexError, dm.DotNetError, RecursionError):
        return ("?",), "?"


def decode(code: bytes, base: int, user_string) -> List[Op]:
    out: List[Op] = []
    pos = 0
    while pos < len(code):
        start = pos
        op = code[pos]
        pos += 1
        if op == 0xFE:
            if pos >= len(code):
                break
            op2 = code[pos]
            pos += 1 + dm._OPERAND2.get(op2, 0)
            out.append(Op(base + start, "op_fe{0:02x}".format(op2)))
            continue
        if 0x15 <= op <= 0x1E:                    # ldc.i4.m1 .. ldc.i4.8
            out.append(Op(base + start, "ldc", op - 0x16))
            continue
        size = dm._OPERAND1.get(op, 0)
        if size is None:
            if pos + 4 > len(code):
                break
            pos += 4 + 4 * struct.unpack_from("<I", code, pos)[0]
            out.append(Op(base + start, "switch"))
            continue
        if pos + size > len(code):
            break
        name = _NAMES.get(op, "op_{0:02x}".format(op))
        value: Any = None
        if op == 0x1F:
            name, value = "ldc", struct.unpack_from("<b", code, pos)[0]
        elif op == 0x20:
            value = struct.unpack_from("<i", code, pos)[0]
        elif op == 0x21:
            value = struct.unpack_from("<q", code, pos)[0]
        elif op == 0x72:
            value = user_string(struct.unpack_from("<I", code, pos)[0] & 0xFFFFFF) or ""
        elif size == 4:
            value = struct.unpack_from("<I", code, pos)[0]
        pos += size
        out.append(Op(base + start, name, value))
    return out


class Module:
    """Parsed once per assembly. Raises ``dm.DotNetError`` (or struct / index errors) on unreadable metadata."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.sections, self.clr, self.md = extra._open(data)
        self.methods: Dict[int, Method] = {}
        self.native_bodies = 0
        self.bad_bodies = 0
        self.truncated = False
        self._names: Dict[int, str] = {}
        typedefs, rows = self.md.rows("TypeDef"), self.md.rows("MethodDef")
        owners: Dict[int, str] = {}
        for i in range(len(typedefs)):
            end = typedefs[i + 1]["MethodList"] if i + 1 < len(typedefs) else len(rows) + 1
            owner = extra._type_name(self.md, i + 1)
            for number in range(typedefs[i]["MethodList"], min(end, len(rows) + 1)):
                owners[number] = owner
        total = 0
        for number, row in enumerate(rows, 1):
            if not row["RVA"]:
                continue
            if row["ImplFlags"] & 3:
                self.native_bodies += 1
                continue
            try:
                body = dm._rva_to_off(row["RVA"], self.sections)
                code = dm.method_body(data, body)
            except (dm.DotNetError, IndexError, struct.error):
                self.bad_bodies += 1
                continue
            if len(self.methods) >= MAX_METHODS or total + len(code) > MAX_TOTAL_IL:
                self.truncated = True
                break
            total += len(code)
            header = 1 if data[body] & 3 == 2 else (struct.unpack_from("<H", data, body)[0] >> 12) * 4
            params, returns = _signature_types(self.md.blob_at(row["Signature"]))
            self.methods[number] = Method(
                number, owners.get(number, "?"), self.md.string(row["Name"]), body + header, body, len(code),
                bool(row["Flags"] & 0x10), params, returns, decode(code, body + header, self.md.user_string))
        self._arrays = {(item["owner"], item["field"]): item["data"] for item in extra.static_field_data(data)}
        self._field_owner: Dict[int, str] = {}
        fields = self.md.rows("Field")
        for i in range(len(typedefs)):
            end = typedefs[i + 1]["FieldList"] if i + 1 < len(typedefs) else len(fields) + 1
            for number in range(typedefs[i]["FieldList"], min(end, len(fields) + 1)):
                self._field_owner[number] = extra._type_name(self.md, i + 1)
        #: static field token -> literal: str (ldstr), bytes (InitializeArray over FieldRVA) or int
        self.static_values: Dict[int, Any] = {}
        for method in self.methods.values():
            self._collect_static_values(method)

    # -- names -------------------------------------------------------------------------------------
    def member(self, token: int) -> str:
        """``Type::Name`` of a call token (framework or own)."""
        if token in self._names:
            return self._names[token]
        table, index = token >> 24, token & 0xFFFFFF
        name = "?"
        if table == 0x06:
            own = self.methods.get(index)
            name = own.full if own else "?"
        elif table == 0x0A and 1 <= index <= len(self.md.rows("MemberRef")):
            row = self.md.rows("MemberRef")[index - 1]
            parent_table, parent = dm._coded(row["Class"], "MemberRefParent")
            owner = "?"
            if parent_table == 0x01 and 1 <= parent <= len(self.md.rows("TypeRef")):
                ref = self.md.rows("TypeRef")[parent - 1]
                space = self.md.string(ref["Namespace"])
                owner = (space + "." if space else "") + self.md.string(ref["Name"])
            elif parent_table == 0x02:
                owner = extra._type_name(self.md, parent)
            name = owner + "::" + self.md.string(row["Name"])
        elif table == 0x2B:
            inner = self.unwrap(token)
            name = self.member(inner) if inner != token else "?"
        self._names[token] = name
        return name

    def unwrap(self, token: int) -> int:
        """MethodSpec (generic instance) -> its method token."""
        if token >> 24 == 0x2B:
            rows = self.md.rows("MethodSpec")
            index = token & 0xFFFFFF
            if 1 <= index <= len(rows):
                table, number = dm._coded(rows[index - 1]["Method"], "MethodDefOrRef")
                return (table << 24) | number
        return token

    def own_method(self, token: int) -> Optional[Method]:
        token = self.unwrap(token)
        return self.methods.get(token & 0xFFFFFF) if token >> 24 == 0x06 else None

    def calls(self, method: Method) -> List[str]:
        return [self.member(op.value) for op in method.ops if op.name in _CALLS]

    def field_array(self, token: int) -> Optional[bytes]:
        index = token & 0xFFFFFF
        rows = self.md.rows("Field")
        if token >> 24 != 0x04 or not 1 <= index <= len(rows):
            return None
        return self._arrays.get((self._field_owner.get(index, "?"), self.md.string(rows[index - 1]["Name"])))

    def _collect_static_values(self, method: Method) -> None:
        last: Any = None
        for op in method.ops:
            if op.name in ("ldstr", "ldc"):
                last = op.value
            elif op.name == "ldtoken":
                blob = self.field_array(op.value)
                if blob is not None:
                    last = blob
            elif op.name == "stsfld":
                if last is not None:
                    self.static_values.setdefault(op.value, last)
                last = None
            elif op.name in _CALLS and not self.member(op.value).endswith("::InitializeArray"):
                last = None

    def arrays_in(self, method: Method) -> List[bytes]:
        found = [self.field_array(op.value) for op in method.ops if op.name == "ldtoken"]
        return [item for item in found if item]


def pixel_access(calls: List[str]) -> bool:
    """The code reads image pixels (GetPixel / LockBits / raw image copies)."""
    return any(re.search(r"(Bitmap::(GetPixel|LockBits)|BitmapData::get_Scan0|BitmapSource::CopyPixels)$", name) for name in calls)
