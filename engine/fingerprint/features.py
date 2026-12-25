"""Function fingerprints that survive code rewriting (design §7). Code is decoded, never run.

One :class:`Fingerprint` per function, built from capstone instructions (or IL):

* **tokens**: every instruction becomes ``OP`` + operand kinds (R / I / M). Registers, immediates and
  encodings are gone; equivalent forms share a token (``xor r,r`` = ``mov r,0``; ``inc r`` = ``add r,1`` =
  ``lea r,[r+1]``; ``test r,r`` = ``cmp r,0``; a jump and its inverse).
* **junk removal**: the vendored detector's no-op tables (identity arithmetic, cancelling pairs, push / pop),
  NOPs, and register writes nothing reads (liveness over the function).
* **chains**: basic blocks joined by unconditional jumps are read as one, and n-grams never cross a chain,
  so reordering blocks changes nothing.
* **grams**: hashed 3-grams per chain; **cfg**: Weisfeiler-Lehman labels of the chain graph + block / edge /
  loop counts; **constants**: distinctive immediates; **apis**: imported functions in address order.

``exact`` hashes the sorted chains: equal for register swaps, reordering and removable junk.
"""

from __future__ import annotations

import bisect
import hashlib
import math
import re
import struct
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import capstone
from capstone import x86 as x86

from ida_ai_malware_analyst_plugin.analysis import code_signals
from ida_ai_malware_analyst_plugin.analysis.code_origin import ANALYSABLE_ORIGINS

VERSION = 1
NGRAM = 3
MIN_TOKENS = 24            # shorter functions say nothing about a family
MAX_INSTRUCTIONS = 6000
MAX_FUNCTIONS = 1500       # largest first; about 25 ms each
WL_ROUNDS = 3

ApiResolver = Callable[[Any], str]


@dataclass(frozen=True)
class Fingerprint:
    address: int
    name: str
    instructions: int               # as decoded
    tokens: int                     # after junk removal
    exact: str
    grams: frozenset                # 32-bit hashes
    wl: Tuple[int, ...]             # sorted multiset of WL labels
    wl_hash: str
    blocks: int
    edges: int
    loops: int
    constants: frozenset
    apis: Tuple[str, ...]
    weight: float = 1.0


def _h32(value: Any) -> int:
    return int.from_bytes(hashlib.blake2b(repr(value).encode("utf-8"), digest_size=4).digest(), "little")


# -- one instruction -> token ------------------------------------------------------------------------

_SKIP = {"nop", "endbr64", "endbr32", "int3", "fnop", "pause"}
_JCC = {}
for _group, _names in (("JE", "je jne jz jnz"), ("JU", "jb jae ja jbe jc jnc jnae jnb jna jnbe"),
                       ("JS", "jl jge jg jle jnge jnl jng jnle"), ("JF", "js jns jo jno jp jnp jpe jpo"),
                       ("JC", "jcxz jecxz jrcxz loop loope loopne")):
    for _name in _names.split():
        _JCC[_name] = _group
_CC = re.compile(r"^(set|cmov)(n?[a-z]+)$")
_RET = {"ret", "retf", "retn", "iretd", "iretq", "hlt", "ud2"}
_OP_NAMES = {"movabs": "MOV", "movzx": "MOVX", "movsx": "MOVX", "movsxd": "MOVX", "sal": "SHL", "shl": "SHL",
             "shr": "SHR", "sar": "SAR", "rol": "ROT", "ror": "ROT", "movaps": "MOVV", "movups": "MOVV", "movdqa": "MOVV",
             "movdqu": "MOVV", "movapd": "MOVV", "movupd": "MOVV"}
_KIND = {x86.X86_OP_REG: "R", x86.X86_OP_IMM: "I", x86.X86_OP_MEM: "M"}


def _imm(op: Any) -> int:
    value = int(op.imm)
    bits = 8 * max(1, int(op.size or 8))
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def token(insn: Any) -> str:
    """Canonical token of one x86 instruction; ``""`` when it carries nothing."""
    m = insn.mnemonic.lower()
    prefix = ""
    if " " in m:
        prefix, m = m.rsplit(" ", 1)
        prefix = "REP." if prefix.startswith("rep") else ""
    if m in _SKIP or m == "jmp":
        return "" if m != "jmp" or insn.operands and insn.operands[0].type == x86.X86_OP_IMM else "JMPX"
    if m in _JCC:
        return _JCC[m]
    if m in _RET:
        return "RET"
    ops = insn.operands
    if m == "call":
        return "CALL" if ops and ops[0].type == x86.X86_OP_IMM else "CALLX"
    kinds = "".join(_KIND.get(op.type, "X") for op in ops)
    if len(ops) == 2 and kinds == "RR" and ops[0].reg == ops[1].reg:
        if m in ("xor", "sub"):
            return "ZERO"
        if m in ("test", "or", "and"):
            return "TST"
    if kinds == "RI":
        value = _imm(ops[1])
        if m in ("mov", "and") and value == 0:
            return "ZERO"
        if m == "cmp" and value == 0:
            return "TST"
    if m in ("inc", "dec"):
        return "ADD" + kinds + "I"
    if m in ("add", "sub") and kinds.endswith("I"):
        return "ADD" + kinds
    if m == "lea":
        mem = ops[1].mem
        if mem.base and mem.base == ops[0].reg and not mem.index:
            return "ADDRI"
        return "LEA"
    match = _CC.match(m)
    if match:
        return match.group(1).upper() + kinds
    name = _OP_NAMES.get(m, m.upper())
    return prefix + name + kinds


# -- junk --------------------------------------------------------------------------------------------

def _operand_text(insn: Any) -> Tuple[str, ...]:
    return tuple(part.strip().replace(" ", "") for part in insn.op_str.lower().split(",")) if insn.op_str else ()


def _is_noop(insn: Any, wide: bool) -> bool:
    m, ops = insn.mnemonic.lower(), insn.operands
    if m in _SKIP:
        return True
    if len(ops) != 2 or ops[0].type != x86.X86_OP_REG:
        return False
    if ops[1].type == x86.X86_OP_REG:
        # x64 "mov eax, eax" zero-extends: kept
        return m in ("mov", "xchg") and ops[0].reg == ops[1].reg and not (wide and ops[0].size == 4)
    if ops[1].type == x86.X86_OP_IMM:
        value = _imm(ops[1])
        return (m in code_signals._IDENTITY_IMM and value == 0) or (m == "and" and value == -1 and not (wide and ops[0].size == 4))
    if m == "lea":
        mem = ops[1].mem
        return bool(mem.base) and mem.base == ops[0].reg and not mem.index and not mem.disp and not (wide and ops[0].size == 4)
    return False


def _cancels(first: Any, second: Any) -> bool:
    a, b = first.mnemonic.lower(), second.mnemonic.lower()
    x, y = _operand_text(first), _operand_text(second)
    if (a, b) in code_signals._PAIRS:
        return True
    if a == "push" and b == "pop":
        return x == y and bool(first.operands) and first.operands[0].type == x86.X86_OP_REG
    if a == b == "xchg":
        return set(x) == set(y) and len(x) == 2
    if (a, b) not in code_signals._INVERSE or x != y or not first.operands or first.operands[0].type != x86.X86_OP_REG:
        return False
    if len(first.operands) == 2 and first.operands[1].type != x86.X86_OP_IMM:
        return a == "xor" or a in ("add", "sub")     # x ^ r ^ r, x + r - r (r unchanged: not the same register)
    return True


def strip_noops(items: Sequence[Any], wide: bool) -> List[Any]:
    """Drop no-ops and adjacent cancelling pairs, nested ones too."""
    out: List[Any] = []
    for insn in items:
        if _is_noop(insn, wide):
            continue
        if out and _cancels(out[-1], insn):
            out.pop()
            continue
        out.append(insn)
    return out


_FULL: Dict[str, str] = {}
for _letter in "abcd":
    for _form in ("r{0}x", "e{0}x", "{0}x", "{0}l", "{0}h"):
        _FULL[_form.format(_letter)] = "r{0}x".format(_letter)
for _short in ("si", "di", "bp", "sp"):
    for _form in ("r{0}", "e{0}", "{0}", "{0}l"):
        _FULL[_form.format(_short)] = "r" + _short
for _number in range(8, 16):
    for _suffix in ("", "d", "w", "b"):
        _FULL["r{0}{1}".format(_number, _suffix)] = "r{0}".format(_number)
_PURE = {"mov", "movabs", "movzx", "movsx", "movsxd", "lea", "xor", "add", "sub", "and", "or", "not", "neg", "inc", "dec", "shl",
         "shr", "sar", "sal", "rol", "ror", "bswap", "imul", "test", "cmp"}


_VOLATILE = frozenset(("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"))
_ARGUMENTS = frozenset(("rcx", "rdx", "r8", "r9", "rdi", "rsi", "rsp", "rax"))      # either x64 convention, thiscall / fastcall
_AT_RETURN = frozenset(("rax", "rsp", "rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"))
_EVERYTHING = frozenset(set(_FULL.values()) | {"flags"})


def _access(insn: Any) -> Tuple[Set[str], Set[str], Set[str], bool]:
    """(registers read, written, fully overwritten, removable when nothing it writes is used)."""
    m = insn.mnemonic.lower()
    if m == "call":
        return set(_ARGUMENTS), set(_VOLATILE) | {"flags"}, set(_VOLATILE) | {"flags"}, False
    if m in _RET:
        return set(_AT_RETURN), set(), set(), False
    try:
        reads, writes = insn.regs_access()
    except capstone.CsError:
        return set(_EVERYTHING), set(), set(), False
    read = {"flags" if "flags" in name else _FULL[name] for name in map(insn.reg_name, reads) if "flags" in name or name in _FULL}
    names = [insn.reg_name(reg) for reg in writes]
    written = {"flags" if "flags" in name else _FULL.get(name, name) for name in names}
    # only a full-width (or zero-extending 32-bit) write ends the old value's life
    full = {"flags" if "flags" in name else _FULL[name] for name in names
            if "flags" in name or name in _FULL and (name[0] == "e" or name[0] == "r" and name[-1] not in "wb")}
    if m.startswith("cmov"):
        full = set()
    ops = insn.operands
    if len(ops) == 2 and m in ("xor", "sub") and ops[0].type == ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg:
        read = set()          # a zeroing idiom does not use the old value
    memory = any(op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE for op in ops)
    return read, written, full, m in _PURE and bool(written) and not memory and "rsp" not in written and written <= _EVERYTHING


def drop_dead_writes(chains: Sequence[Sequence[Any]], links: Sequence[Set[int]], open_ended: bool = False) -> List[List[Any]]:
    """Remove register / flag writes nothing reads (liveness over the whole function).

    ``open_ended``: a jump whose targets are unknown exists, so everything counts as used at the end of
    chains without successors."""
    facts = [[_access(insn) for insn in chain] for chain in chains]

    def through(number: int, live: Set[str]) -> Tuple[Set[str], List[Any]]:
        kept = []
        for insn, (read, written, full, removable) in zip(reversed(chains[number]), reversed(facts[number])):
            if removable and not written & live:
                continue
            live = (live - full) | read
            kept.append(insn)
        kept.reverse()
        return live, kept

    entry: List[Set[str]] = [set() for _ in chains]
    outside = set(_EVERYTHING) if open_ended else set(_AT_RETURN)
    before: List[List[int]] = [[] for _ in chains]
    for number, targets in enumerate(links):
        for item in targets:
            before[item].append(number)
    todo, queued, steps = list(range(len(chains))), set(range(len(chains))), 0
    while todo and steps < 60 * len(chains):
        number = todo.pop()
        queued.discard(number)
        steps += 1
        out = set().union(*(entry[item] for item in links[number])) if links[number] else set(outside)
        live, _kept = through(number, out)
        if live != entry[number]:
            entry[number] = live
            todo += [item for item in before[number] if item not in queued]
            queued.update(before[number])
    if todo:
        return [list(chain) for chain in chains]
    return [through(number, set().union(*(entry[item] for item in links[number])) if links[number] else set(outside))[1]
            for number in range(len(chains))]


# -- control flow ------------------------------------------------------------------------------------

def _target(insn: Any) -> Optional[int]:
    ops = insn.operands
    return int(ops[0].imm) if ops and ops[0].type == x86.X86_OP_IMM else None


def _chains(insns: Sequence[Any]) -> Tuple[List[List[Any]], List[Set[int]], bool]:
    """(instructions per chain, successors per chain, has unresolved jumps); entry chain first."""
    at = {insn.address: index for index, insn in enumerate(insns)}
    leaders = {0}
    for index, insn in enumerate(insns):
        m = insn.mnemonic.lower()
        if m in _JCC or m == "jmp" or m in _RET:
            if index + 1 < len(insns):
                leaders.add(index + 1)
            target = _target(insn) if m not in _RET else None
            if target in at:
                leaders.add(at[target])
    starts = sorted(leaders)
    block_of = {start: number for number, start in enumerate(starts)}
    blocks, following = [], []
    for number, start in enumerate(starts):
        end = starts[number + 1] if number + 1 < len(starts) else len(insns)
        body = list(insns[start:end])
        last = body[-1]
        m = last.mnemonic.lower()
        successors: List[int] = []
        if m in _JCC or m == "jmp":
            target = _target(last)
            if target in at:
                successors.append(block_of[at[target]])
        # gaps between instructions (data, moved blocks) are not fall-through
        if m not in _RET and m != "jmp" and end < len(insns) and insns[end].address == last.address + last.size:
            successors.append(number + 1)
        blocks.append(body)
        following.append(successors)
    # a block that only jumps on is a layout detail: link past it
    for successors in following:
        for position, item in enumerate(successors):
            passed = set()
            while (len(blocks[item]) == 1 and blocks[item][0].mnemonic.lower() == "jmp" and len(following[item]) == 1
                   and item not in passed):
                passed.add(item)
                item = following[item][0]
            successors[position] = item
    # unreachable blocks (junk behind a jump) do not count
    seen, stack = {0}, [0]
    while stack:
        for item in following[stack.pop()]:
            if item not in seen:
                seen.add(item)
                stack.append(item)
    table = any(blocks[item][-1].mnemonic.lower() == "jmp" and _target(blocks[item][-1]) is None for item in seen)
    if table:
        seen = set(range(len(blocks)))          # jump table: targets unknown, keep every block
    incoming = Counter(item for number in seen for item in set(following[number]))
    head: Dict[int, int] = {}
    joined = {following[item][0] for item in seen if len(following[item]) == 1 and following[item][0] != item
              and incoming[following[item][0]] == 1}
    chains, order = [], []
    for number in sorted(seen):
        if number and number in joined:
            continue                             # joined to its only predecessor below
        body, current, visited = [], number, set()
        while current not in visited:
            visited.add(current)
            head[current] = len(chains)
            body += blocks[current]
            nxt = following[current]
            if len(nxt) == 1 and nxt[0] != number and nxt[0] != 0 and incoming[nxt[0]] == 1:
                current = nxt[0]
            else:
                break
        chains.append(body)
        order.append(current)
    links = [{head[item] for item in following[last] if item in head} for last in order]
    return chains, links, table


def _back_edges(links: Sequence[Set[int]], sizes: Sequence[int]) -> int:
    """Depth-first from the entry: independent of block addresses."""
    if not links:
        return 0
    loops, state = 0, {0: 1}
    walk = [(0, iter(sorted(links[0], key=lambda item: sizes[item])))]
    while walk:
        node, pending = walk[-1]
        item = next(pending, None)
        if item is None:
            state[node] = 2
            walk.pop()
        elif state.get(item) == 1:
            loops += 1
        elif item not in state:
            state[item] = 1
            walk.append((item, iter(sorted(links[item], key=lambda other: sizes[other]))))
    return loops


def _simplify(bodies: Sequence[List[Any]], links: Sequence[Set[int]]) -> Tuple[List[List[Any]], List[Set[int]]]:
    """After junk removal: drop chains that became empty and join chains with one way in and out."""
    bodies, links = {i: list(item) for i, item in enumerate(bodies)}, {i: set(item) for i, item in enumerate(links)}
    incoming: Dict[int, Set[int]] = {number: set() for number in bodies}
    for number, targets in links.items():
        for item in targets:
            incoming[item].add(number)
    todo = sorted(bodies, reverse=True)
    while todo:
        number = todo.pop()
        if number not in bodies or len(links[number]) != 1:
            continue
        target = next(iter(links[number]))
        if target in (number, 0):
            continue
        if incoming[target] == {number}:
            bodies[number] += bodies.pop(target)
            links[number] = links.pop(target)
            del incoming[target]
            for item in links[number]:
                incoming[item] = (incoming[item] - {target}) | {number}
            todo.append(number)
        elif not bodies[number] and number:
            sources = incoming.pop(number)
            incoming[target] = (incoming[target] - {number}) | sources
            for source in sources:
                links[source] = (links[source] - {number}) | {target}
            del bodies[number], links[number]
            todo.extend(sources | {target})
    order = {number: position for position, number in enumerate(sorted(bodies))}
    return [bodies[number] for number in order], [{order[item] for item in links[number]} for number in order]


def _weisfeiler_lehman(links: Sequence[Set[int]], loops: int) -> Tuple[Tuple[int, ...], str]:
    back: List[Set[int]] = [set() for _ in links]
    for node, targets in enumerate(links):
        for item in targets:
            back[item].add(node)
    labels = [_h32((len(out), len(into))) for out, into in zip(links, back)]
    for _round in range(WL_ROUNDS):
        labels = [_h32((labels[node], sorted(labels[i] for i in links[node]), sorted(labels[i] for i in back[node])))
                  for node in range(len(links))]
    ordered = tuple(sorted(labels))
    return ordered, "{0:08x}".format(_h32((ordered, loops)))


# -- constants ---------------------------------------------------------------------------------------

def _distinctive(value: int, in_image: Callable[[int], bool]) -> bool:
    value &= 0xFFFFFFFFFFFFFFFF
    low = value & 0xFFFFFFFF
    if low in code_signals.CRYPTO_IMMEDIATES:
        return True
    if value < 0x10000 or value >= 0xFFFFFFFFFFFF0000 or 0xFFFF0000 <= value <= 0xFFFFFFFF or in_image(value):
        return False
    text = "{0:x}".format(value)
    # masks, powers of two and round sizes are everywhere
    return len(set(text)) >= 4 and value & (value - 1) != 0 and value & (value + 1) != 0 and not text.endswith("0000")


# -- assembly of a fingerprint -----------------------------------------------------------------------

def _assemble(address: int, name: str, instructions: int, chains: Sequence[Sequence[str]], links: Sequence[Set[int]],
              shape: Tuple[int, int, int], constants: Iterable[int], apis: Sequence[str]) -> Fingerprint:
    grams = set()
    for chain in chains:
        padded = ["^"] + list(chain) + ["$"]
        grams.update(_h32(tuple(padded[i:i + NGRAM])) for i in range(len(padded) - NGRAM + 1))
    labels, wl_hash = _weisfeiler_lehman(links, shape[2])
    total = sum(len(chain) for chain in chains)
    exact = hashlib.sha256("|".join(sorted(" ".join(chain) for chain in chains)).encode()).hexdigest()[:32]
    return Fingerprint(address, name, instructions, total, exact, frozenset(grams), labels, wl_hash, shape[0], shape[1], shape[2],
                       frozenset(int(item) & 0xFFFFFFFFFFFFFFFF for item in constants), tuple(apis),
                       round(math.log2(max(2.0, total / 6.0)), 3))


def fingerprint(insns: Sequence[Any], name: str = "", api_of: Optional[ApiResolver] = None, wide: bool = True,
                in_image: Callable[[int], bool] = lambda value: False) -> Optional[Fingerprint]:
    """``insns``: capstone instructions (detail on) of one function, entry first or in address order."""
    insns = list(insns)[:MAX_INSTRUCTIONS]
    if not insns:
        return None
    chains, links, table = _chains(insns)
    tokens, constants, calls = [], set(), []
    bodies = [[insn for insn in chain if insn.mnemonic.lower() != "jmp" or _target(insn) is None] for chain in chains]
    for _round in range(4):
        before = sum(map(len, bodies))
        bodies = drop_dead_writes([strip_noops(body, wide) for body in bodies], links, table)
        if sum(map(len, bodies)) == before:
            break
    bodies, links = _simplify(bodies, links)
    shape = (len(bodies), sum(map(len, links)), _back_edges(links, [len(body) for body in bodies]))
    for clean in bodies:
        tokens.append([item for item in map(token, clean) if item])
        for insn in clean:
            m = insn.mnemonic.lower()
            if m not in _JCC and m != "call":
                constants.update(int(op.imm) for op in insn.operands
                                 if op.type == x86.X86_OP_IMM and _distinctive(int(op.imm), in_image))
            if api_of is not None and (m == "call" or m == "jmp"):
                api = api_of(insn)
                if api:
                    calls.append(api)
    return _assemble(insns[0].address, name, len(insns), tokens, links, shape, constants, calls)


# -- sources -----------------------------------------------------------------------------------------

def _bare(api: str) -> str:
    text = api.split("!", 1)[-1]
    return text[:-1] if len(text) > 4 and text[-1] in "AW" and text[-2].islower() else text


def native(db: Any, overview: Any = None, ranked: Sequence[Any] = ()) -> List[Fingerprint]:
    """Author / unknown-origin functions of a case (GhidraDb shim); library, runtime and thunks are left out."""
    if overview is not None:
        wanted = [item.address for item in overview.functions
                  if item.origin in ANALYSABLE_ORIGINS and not item.is_thunk and not item.is_library]
    else:
        wanted = [ea for ea, item in db.functions.items() if not item.get("library") and not item.get("thunk")]
    scores = {item.address: item.score for item in ranked}
    # the biggest functions first when the cap applies
    wanted = sorted(wanted, key=lambda ea: -len(db.functions[ea]["heads"]) if ea in db.functions else 0)[:MAX_FUNCTIONS]
    ranges = [(item.start_ea, item.end_ea) for item in db.segments]

    def in_image(value: int) -> bool:
        return any(start <= value < end for start, end in ranges)

    def api_of(insn: Any) -> str:
        for target, _kind in db.refs_from.get(insn.address, ()):
            if target in db.import_names:
                return _bare(db.import_names[target])
            thunk = db.functions.get(target)
            if thunk and thunk.get("thunk"):
                return _bare(str(thunk.get("thunk_target") or thunk["name"]))
        return ""

    output = []
    for address in wanted:
        item = db.functions.get(address)
        if item is None or len(item["heads"]) < MIN_TOKENS:
            continue
        heads = [int(head) for head in item["heads"]]
        ordered = heads[bisect.bisect_left(heads, address):] + heads[:bisect.bisect_left(heads, address)]
        found = fingerprint([insn for insn in map(db.insn, ordered[:MAX_INSTRUCTIONS]) if insn is not None], item["name"], api_of,
                            db.bits == 64, in_image)
        if found is not None and found.tokens >= MIN_TOKENS:
            output.append(_weighted(found, scores.get(address, 0)))
    return output


def _weighted(item: Fingerprint, score: int) -> Fingerprint:
    from dataclasses import replace

    return replace(item, weight=round(item.weight + min(max(score, 0), 60) / 15.0 + min(len(item.constants), 6) * 0.25, 3))


def pdata(path: Path, limit: int = 1500) -> List[Fingerprint]:
    """Functions of any x64 PE from its exception directory (no Ghidra): used for the clean background set."""
    import pefile

    pe = pefile.PE(str(path), fast_load=True)
    if pe.FILE_HEADER.Machine != 0x8664:
        return []
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    base, image = int(pe.OPTIONAL_HEADER.ImageBase), pe.get_memory_mapped_image()
    slots = {int(imp.address): _bare(imp.name.decode("ascii", "replace")) for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []
             for imp in entry.imports if imp.name}
    table = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    entries = []
    for offset in range(table.VirtualAddress, min(table.VirtualAddress + table.Size, len(image)) - 11, 12):
        start, end, _unwind = struct.unpack_from("<III", image, offset)
        if 0 < start < end <= len(image) and end - start >= 80:
            entries.append((start, end))
    if len(entries) > limit:
        entries = entries[::len(entries) // limit + 1]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def api_of(insn: Any) -> str:
        op = insn.operands[0] if insn.operands else None
        if op is not None and op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
            return slots.get(insn.address + insn.size + op.mem.disp, "")
        return ""

    output = []
    for start, end in entries:
        found = fingerprint(list(md.disasm(image[start:end], base + start)), "sub_{0:X}".format(base + start), api_of, True,
                            lambda value: base <= value < base + len(image))
        if found is not None and found.tokens >= MIN_TOKENS:
            output.append(found)
    return output


# -- IL ----------------------------------------------------------------------------------------------

def _il_token(text: str, data: bytes) -> str:
    op = data[0]
    if op == 0xFE:
        op2 = data[1]
        return {0x09: "LDARG", 0x0A: "LDARG", 0x0B: "STARG", 0x0C: "LDLOC", 0x0D: "LDLOC", 0x0E: "STLOC"}.get(op2, text)
    if op == 0x00:
        return ""
    for low, high, name in ((0x02, 0x05, "LDARG"), (0x06, 0x09, "LDLOC"), (0x0A, 0x0D, "STLOC"), (0x15, 0x20, "LDC")):
        if low <= op <= high:
            return name
    if 0x0E <= op <= 0x13:
        return ("LDARG", "LDARG", "STARG", "LDLOC", "LDLOC", "STLOC")[op - 0x0E]
    if op in (0x2B, 0x38):
        return "BR"
    if 0x2C <= op <= 0x37:
        return _il_token(text, bytes([op + 0x0D]))
    if op in (0x39, 0x3A):
        return "BRT"
    if 0x3B <= op <= 0x44:
        return "BCMP"
    return text


def dotnet(data: bytes, ranked: Sequence[Any] = ()) -> List[Fingerprint]:
    """IL methods of an assembly. Chains are split at branches in listing order (no IL block reordering)."""
    from engine.yara import code_bytes
    from ida_ai_malware_analyst_plugin.analysis import dotnet_meta

    del ranked
    info = dotnet_meta.analyse(data)
    own = tuple(name + "::" for name in info["types"])
    calls = {item["method"]: item["calls"] for item in info["per_method"]}
    strings = {item["method"]: item["strings"] for item in info["per_method"]}
    output = []
    for source in code_bytes.il_sources(data, [(name, "core", "") for name in calls], "exact"):
        chains, current, constants = [], [], set()
        for item in source.instructions:
            text = _il_token(item.text, item.data)
            if text:
                current.append(text)
            if item.data[0] == 0x20 and _distinctive(struct.unpack_from("<I", item.data, 1)[0], lambda value: False):
                constants.add(struct.unpack_from("<I", item.data, 1)[0])
            if text in ("BR", "BRT", "BCMP") or item.data[0] in (0x2A, 0x7A, 0x45):
                chains.append(current)
                current = []
        chains.append(current)
        chains = [chain for chain in chains if chain]
        links = [({index + 1} if index + 1 < len(chains) else set()) for index in range(len(chains))]
        constants.update(_h32(text) for text in strings[source.name] if len(text) >= 8)
        apis = [name for name in calls[source.name] if not name.startswith(own)]
        found = _assemble(source.address, source.name, len(source.instructions), chains, links,
                          (len(chains), max(0, len(chains) - 1), 0), constants, apis)
        if found.tokens >= MIN_TOKENS:
            output.append(found)
    return output
