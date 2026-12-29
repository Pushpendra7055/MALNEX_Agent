"""Rough Python source rebuilt from ``pycdas`` disassembly, for when ``pycdc`` cannot decompile a .pyc completely.

A small stack machine walks each code object's instructions (Python 2.7 - 3.13 opcode names) and writes statements:
imports, assignments, calls, attribute access, returns, with constants in place. Control flow is not rebuilt (jumps
are listed as comments), so the result is for reading and signal matching, not for running. It is sample content:
data, never instructions. Nothing is executed; the input is pycdas's text output.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

HEADER = "# rough reconstruction from pycdas disassembly: statements only, control flow not rebuilt (not runnable)\n"
MAX_OUT = 4 * 1024 * 1024
MAX_STACK = 256
_LINE = re.compile(r"^(\s*)(\d+)\s+([A-Z_0-9]+)\s*(.*?)\s*$")
_OPERAND = re.compile(r"^-?\d+:\s*(.*)$")
_BINARY = {"BINARY_ADD": "+", "BINARY_SUBTRACT": "-", "BINARY_MULTIPLY": "*", "BINARY_TRUE_DIVIDE": "/",
           "BINARY_FLOOR_DIVIDE": "//", "BINARY_MODULO": "%", "BINARY_POWER": "**", "BINARY_XOR": "^", "BINARY_AND": "&",
           "BINARY_OR": "|", "BINARY_LSHIFT": "<<", "BINARY_RSHIFT": ">>", "INPLACE_ADD": "+", "INPLACE_XOR": "^"}


def _operand(text: str) -> str:
    match = _OPERAND.match(text)
    value = match.group(1) if match else text
    value = re.sub(r"^(?:NULL\s*\+\s*|NULL\|self\s*\+\s*|self\s*\+\s*)", "", value)
    return value.strip()


class _Code:
    def __init__(self, name: str, indent: int) -> None:
        self.name, self.indent = name, indent
        self.args: List[str] = []
        self.lines: List[str] = []
        self.stack: List[str] = []
        self.module: str = ""

    def push(self, value: str) -> None:
        if len(self.stack) < MAX_STACK:
            self.stack.append(value[:2000])

    def pop(self, default: str = "?") -> str:
        return self.stack.pop() if self.stack else default

    def pops(self, count: int) -> List[str]:
        count = max(0, min(count, MAX_STACK))
        values = [self.pop() for _ in range(count)]
        return list(reversed(values))

    def emit(self, line: str) -> None:
        self.lines.append(line[:4000])

    def step(self, op: str, raw: str) -> None:
        arg = _operand(raw)
        lead = re.match(r"^-?\d+", raw)
        number = int(lead.group(0)) if lead else 0
        if op in ("LOAD_NAME", "LOAD_GLOBAL", "LOAD_FAST", "LOAD_DEREF", "LOAD_CLOSURE", "LOAD_FAST_CHECK",
                  "LOAD_FAST_AND_CLEAR", "LOAD_CLASSDEREF", "LOAD_FROM_DICT_OR_GLOBALS", "LOAD_LOCALS"):
            self.push(arg)
        elif op in ("LOAD_FAST_LOAD_FAST",):
            for part in arg.split(","):
                self.push(part.strip())
        elif op == "LOAD_CONST" or op == "RETURN_CONST":
            value = "<function {0}>".format(arg.split()[-1]) if arg.startswith("<CODE>") else arg
            if op == "RETURN_CONST":
                self.emit("return " + value)
            else:
                self.push(value)
        elif op in ("LOAD_ATTR", "LOAD_METHOD", "LOAD_SUPER_ATTR"):
            self.push("{0}.{1}".format(self.pop(), arg))
        elif op == "IMPORT_NAME":
            self.pops(2)
            self.module = arg
            self.push("__import__:" + arg)
        elif op == "IMPORT_FROM":
            self.emit("from {0} import {1}".format(self.module, arg))
            self.push(arg)
        elif op == "IMPORT_STAR":
            self.emit("from {0} import *".format(self.module))
            self.pop()
        elif op in ("STORE_NAME", "STORE_FAST", "STORE_GLOBAL", "STORE_DEREF"):
            value = self.pop()
            if value.startswith("__import__:"):
                module = value.split(":", 1)[1]
                self.emit("import " + module if module.split(".")[0] == arg or module == arg else "import {0} as {1}".format(module, arg))
            elif value.startswith("<function ") and value[10:-1] == arg:
                self.emit("def {0}(...): ...  # code object below".format(arg))
            elif value != arg:     # imported names (from x import arg) are already written
                self.emit("{0} = {1}".format(arg, value))
        elif op == "STORE_ATTR":
            owner, value = self.pop(), self.pop()
            self.emit("{0}.{1} = {2}".format(owner, arg, value))
        elif op == "STORE_SUBSCR":
            key, owner, value = self.pop(), self.pop(), self.pop()
            self.emit("{0}[{1}] = {2}".format(owner, key, value))
        elif op in ("CALL", "CALL_FUNCTION", "CALL_METHOD", "CALL_FUNCTION_KW", "CALL_KW", "PRECALL_FUNCTION"):
            names = self.pop() if op in ("CALL_FUNCTION_KW", "CALL_KW") else ""
            args = self.pops(number)
            if names.startswith("(") and names.endswith(")"):
                keys = [item.strip().strip("'\"") for item in names[1:-1].split(",") if item.strip()]
                if keys and len(keys) <= len(args):
                    args = args[:len(args) - len(keys)] + ["{0}={1}".format(k, v) for k, v in zip(keys, args[len(args) - len(keys):])]
            self.push("{0}({1})".format(self.pop(), ", ".join(args)))
        elif op == "CALL_FUNCTION_EX":
            kwargs = self.pop() if number & 1 else ""
            args = self.pop()
            self.push("{0}(*{1}{2})".format(self.pop(), args, ", **" + kwargs if kwargs else ""))
        elif op == "KW_NAMES":
            self.push(arg)
        elif op in ("BUILD_LIST", "BUILD_TUPLE", "BUILD_SET"):
            values = self.pops(number)
            left, right = {"BUILD_LIST": "[]", "BUILD_TUPLE": "()", "BUILD_SET": "{}"}[op]
            self.push(left + ", ".join(values) + right)
        elif op == "BUILD_MAP":
            values = self.pops(2 * number)
            self.push("{" + ", ".join("{0}: {1}".format(values[i], values[i + 1]) for i in range(0, len(values) - 1, 2)) + "}")
        elif op == "BUILD_CONST_KEY_MAP":
            keys = self.pop()
            values = self.pops(number)
            self.push("dict({0}, {1})".format(keys, ", ".join(values)))
        elif op == "BUILD_STRING":
            self.push(" + ".join(self.pops(number)))
        elif op in ("FORMAT_VALUE", "FORMAT_SIMPLE", "CONVERT_VALUE"):
            self.push("str({0})".format(self.pop()))
        elif op == "BINARY_OP" or op in _BINARY:
            symbol = _BINARY.get(op) or (re.search(r"\(([^)]+)\)", raw).group(1) if re.search(r"\(([^)]+)\)", raw) else "?")
            right, left = self.pop(), self.pop()
            self.push("({0} {1} {2})".format(left, symbol, right))
        elif op in ("BINARY_SUBSCR",):
            key = self.pop()
            self.push("{0}[{1}]".format(self.pop(), key))
        elif op in ("BINARY_SLICE",):
            end, start = self.pop(), self.pop()
            self.push("{0}[{1}:{2}]".format(self.pop(), start, end))
        elif op == "COMPARE_OP" or op in ("IS_OP", "CONTAINS_OP"):
            right, left = self.pop(), self.pop()
            symbol = re.search(r"\(([^)]+)\)", raw)
            self.push("({0} {1} {2})".format(left, symbol.group(1) if symbol else op.lower(), right))
        elif op in ("UNARY_NOT", "UNARY_NEGATIVE", "UNARY_INVERT", "TO_BOOL"):
            self.push("{0}{1}".format({"UNARY_NOT": "not ", "UNARY_NEGATIVE": "-", "UNARY_INVERT": "~"}.get(op, ""), self.pop()))
        elif op in ("POP_TOP",):
            value = self.pop()
            if value.endswith(")"):
                self.emit(value)
        elif op in ("RETURN_VALUE",):
            self.emit("return " + self.pop())
        elif op in ("POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE", "POP_JUMP_FORWARD_IF_FALSE", "POP_JUMP_FORWARD_IF_TRUE",
                    "POP_JUMP_IF_NONE", "POP_JUMP_IF_NOT_NONE", "JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"):
            self.emit("# if {0}{1}: ...".format("not " if "FALSE" in op else "", self.pop()))
        elif op in ("GET_ITER",):
            self.push("iter({0})".format(self.pop()))
        elif op in ("FOR_ITER",):
            self.emit("# for ... in {0}:".format(self.stack[-1] if self.stack else "?"))
            self.push("<item>")
        elif op in ("RAISE_VARARGS",):
            self.emit("raise " + ", ".join(self.pops(number)))
        elif op in ("MAKE_FUNCTION",):
            if self.stack and self.stack[-1].startswith("<function "):
                code = self.pop()
                self.pops(bin(number & 0x0F).count("1")) if number & 0x0F and not number & 0x100 else None
                self.push(code)
        elif op in ("DUP_TOP", "COPY"):
            if self.stack:
                self.push(self.stack[-1])
        elif op in ("ROT_TWO", "SWAP") and len(self.stack) >= 2:
            self.stack[-1], self.stack[-2] = self.stack[-2], self.stack[-1]
        elif op in ("UNPACK_SEQUENCE", "UNPACK_EX"):
            value = self.pop()
            for index in range(max(0, min(number, 32))):
                self.push("{0}[{1}]".format(value, number - 1 - index))
        elif op in ("LIST_APPEND", "SET_ADD", "LIST_EXTEND", "SET_UPDATE", "DICT_UPDATE", "DICT_MERGE", "MAP_ADD"):
            self.pop()
        elif op in ("DELETE_NAME", "DELETE_FAST", "DELETE_GLOBAL"):
            self.emit("del " + arg)
        # everything else (RESUME, NOP, PUSH_NULL, PRECALL, CACHE, EXTENDED_ARG, jumps, blocks): no statement


_CONST = re.compile(r"^\s+(?:[bu]?'(.{4,2000})'|[bu]?\"(.{4,2000})\")\s*$")


def constants(text: str, limit: int = 6000) -> List[str]:
    """String constants listed in the ``[Constants]`` sections of ``pycdas`` / 1shot disassembly, in order, unique.

    PyArmor BCC mode compiles function bodies to native code, so their statements are not in the disassembly; the
    constants of those code objects still are, and they carry the URLs, paths, SQL and keys the code uses."""
    found: List[str] = []
    seen = set()
    sections = {}       # indent of a section header -> its name (nested code objects sit inside [Constants])
    for line in text.splitlines():
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if stripped.startswith("[") and stripped.endswith("]"):
            sections = {level: name for level, name in sections.items() if level < indent}
            sections[indent] = stripped
            continue
        # the deepest open header above this line governs it (tuple / frozenset constants nest their items deeper)
        owner = max((level for level in sections if level < indent), default=-1)
        if sections.get(owner) != "[Constants]":
            continue
        match = _CONST.match(line)
        if not match:
            continue
        value = match.group(1) or match.group(2) or ""
        if value.startswith("__pyarmor") or value in seen:
            continue
        seen.add(value)
        found.append(value)
        if len(found) >= limit:
            break
    return found


def reconstruct(text: str) -> str:
    """Python-like statements per code object from ``pycdas`` output; "" when nothing usable was found."""
    stack: List[_Code] = []
    done: List[_Code] = []
    current: Optional[_Code] = None
    in_disassembly = False
    disassembly_indent = -1
    pending_args: List[Tuple[int, str]] = []
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if stripped.startswith("Object Name:"):
            while stack and stack[-1].indent >= indent:
                done.append(stack.pop())
            stack.append(_Code(stripped.split(":", 1)[1].strip(), indent))
            in_disassembly = False
            section = ""
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            in_disassembly = stripped == "[Disassembly]"
            if in_disassembly:
                disassembly_indent = indent
                current = next((code for code in reversed(stack) if code.indent == indent), stack[-1] if stack else None)
            continue
        if section == "[Locals+Names]" and stack and stripped.startswith("'") and stack[-1].indent == indent - 4:
            pending_args.append((id(stack[-1]), stripped.strip("'")))
            if len(stack[-1].args) < 32:
                stack[-1].args.append(stripped.strip("'"))
        if in_disassembly and current is not None:
            match = _LINE.match(line)
            if match and len(match.group(1)) > disassembly_indent:
                try:
                    current.step(match.group(3), match.group(4))
                except (IndexError, ValueError, AttributeError):
                    continue
    done.extend(reversed(stack))
    out: List[str] = [HEADER]
    size = len(HEADER)
    for code in sorted(done, key=lambda item: item.indent):
        if not code.lines:
            continue
        if code.name == "<module>":
            block = [line for line in code.lines]
            prefix = ""
        else:
            block = ["def {0}():  # locals: {1}".format(re.sub(r"[^\w.]", "_", code.name), ", ".join(code.args[:12]) or "-")]
            prefix = "    "
        for line in block if code.name == "<module>" else block[:1]:
            out.append(line)
        for line in ([] if code.name == "<module>" else code.lines):
            out.append(prefix + line)
        out.append("")
        size += sum(len(line) + 1 for line in code.lines)
        if size > MAX_OUT:
            out.append("# ... output capped")
            break
    return "\n".join(out) if len(out) > 1 else ""
