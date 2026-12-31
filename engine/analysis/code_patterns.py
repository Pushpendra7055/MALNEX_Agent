"""Native code patterns read from the Ghidra export (``ghidra_raw.json``) after L2, before the L3 verdict.

The L3 scorer sees API *combinations per function*. Loaders spread one job over several functions (find the carrier
file, read it, decode it, make it executable, call it), so this step follows each function's callees (depth 2) and
looks for whole chains:

* ``file_payload_exec``  - a file is read into memory that is then made executable (read -> alloc -> protect -> run)
* ``payload_carrier``    - the file is picked by a wildcard such as ``*.png`` (payload hidden in an image / data file)
* ``host_code_patch``    - a DLL takes the host EXE's base (GetModuleHandle), walks its PE headers and rewrites its
  code (VirtualProtect + FlushInstructionCache): an entry-point patch or hook typical of side-loading proxies
* ``uac_relaunch``       - token elevation check, then ShellExecute "runas" (relaunch elevated)

Nothing runs: only the export and the sample's bytes are read. Findings are ``StaticFinding`` objects, scored by the
verdict as ``static:<category>``; ``facts`` carries the subtype and next-step hints used by final_verdict.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

from engine.lang._bin import Image

FILE_READ = {"CreateFileA", "CreateFileW", "ReadFile", "GetFileSize", "GetFileSizeEx", "MapViewOfFile",
             "CreateFileMappingA", "CreateFileMappingW", "NtReadFile", "fread", "_wfopen", "fopen"}
ALLOC = {"VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory", "HeapAlloc", "LocalAlloc", "GlobalAlloc"}
PROTECT = {"VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"}
RUN = {"FlushInstructionCache", "CreateThread", "EnumSystemLocalesA", "EnumSystemLocalesW", "CreateFiber",
       "SwitchToFiber", "QueueUserAPC", "CallWindowProcA", "CallWindowProcW"}
FIND = {"FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW", "FindNextFileA", "FindNextFileW"}
SHELL = {"ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW"}
TOKEN = {"GetTokenInformation", "CheckTokenMembership", "IsUserAnAdmin", "OpenProcessToken"}
MODULE = {"GetModuleHandleA", "GetModuleHandleW", "GetModuleHandleExA", "GetModuleHandleExW"}
CARRIER = re.compile(r"\*\.(png|jpe?g|bmp|gif|ico|tiff?|webp|wav|mp3|dat|bin|log|txt|tmp|db|cfg|ini|pak)\b", re.I)
IMAGE_EXT = {"png", "jpg", "jpeg", "bmp", "gif", "ico", "tif", "tiff", "webp", "wav", "mp3"}
DEPTH = 2
#: a function that references this many distinct APIs itself fills an import table by hand (the IAT of an image it maps
#: into memory): it stores the pointers, it does not call them, so it is not the payload chain
IAT_FILL_MIN = 40
IAT_FILL_DENSITY = 0.25   # ... in a short run of stores: at least one API pointer per four instructions, none called
MANUAL_MAP_WEIGHT = 10


def _api(name: str) -> str:
    """``PTR_CreateFileW_1800250d0`` / ``CreateFileW`` / ``KERNEL32.DLL::CreateFileW`` -> ``CreateFileW``."""
    name = name.split("::")[-1]
    match = re.match(r"^(?:PTR_|__imp_)?([A-Za-z_][A-Za-z0-9_]*?)(?:_[0-9a-fA-F]{6,16})?$", name)
    return match.group(1) if match else name


TABLE_WORDS = 64     # pointer words read from a static table a function references
TABLE_GAP = 4        # ... the table ends after this many words in a row that are not function entries


class _Graph:
    def __init__(self, raw: Dict[str, Any], data: Optional[bytes] = None) -> None:
        self.functions = [f for f in raw.get("functions") or () if not f.get("library")]
        self.by_entry = {f["entry"]: f for f in self.functions}
        named = {int(k): str(v) for k, v in (raw.get("named") or {}).items() if str(k).isdigit()}
        strings = {int(s["address"]): str(s.get("value") or "") for s in raw.get("strings") or () if "address" in s}
        owner: Dict[int, int] = {}
        for f in self.functions:
            for head in f.get("heads") or ():
                owner[head] = f["entry"]
        thunks = {f["entry"]: _api(f.get("thunk_target") or f.get("name") or "") for f in raw.get("functions") or ()
                  if f.get("thunk")}
        self.apis: Dict[int, Set[str]] = {}
        self.strings: Dict[int, Set[str]] = {}
        self.callees: Dict[int, Set[int]] = {}
        for source, target, kind in raw.get("references") or ():
            entry = owner.get(source)
            if entry is None:
                continue
            if target in thunks and thunks[target]:
                self.apis.setdefault(entry, set()).add(thunks[target])
            elif target in self.by_entry and target != entry and kind in ("c", "j", "d"):
                # "d": the function's address is taken (a dispatch table filled at run time, a thread / window / hook
                # callback): the code reaches it through that pointer
                self.callees.setdefault(entry, set()).add(target)
            elif target in named and (named[target].startswith(("PTR_", "__imp_")) or "::" in named[target]):
                self.apis.setdefault(entry, set()).add(_api(named[target]))
            text = strings.get(target)
            if text is not None:
                self.strings.setdefault(entry, set()).add(text)
        # static dispatch tables in the file (command / handler arrays): a function that references a table of function
        # pointers reaches every handler in it
        if data:
            self._table_edges(raw, data, owner)
        # library code is left out of the graph: the APIs an author function reaches through it (engine.analysis.libid,
        # "linked APIs") count as its own, up to the same depth the closure walks
        for f in self.functions:
            for item in f.get("linked_apis") or ():
                if item.get("api") and (item.get("direct") or int(item.get("depth") or 9) <= DEPTH):
                    self.apis.setdefault(f["entry"], set()).add(_api(str(item["api"])))

    def _table_edges(self, raw: Dict[str, Any], data: bytes, owner: Dict[int, int]) -> None:
        try:
            image = Image(data)
        except Exception:
            return
        size = 8 if getattr(image, "is64", False) else 4
        every = {int(f["entry"]) for f in raw.get("functions") or ()}
        tables: Dict[int, Set[int]] = {}
        for source, target, kind in raw.get("references") or ():
            entry = owner.get(source)
            if kind == "d" and entry is not None and target not in every:
                tables.setdefault(int(target), set()).add(entry)
        cache: Dict[int, List[int]] = {}
        for table, users in tables.items():
            if table not in cache:
                cache[table] = self._handlers(image, data, table, size, every)
            for handler in cache[table]:
                if handler in self.by_entry:
                    for entry in users:
                        if handler != entry:
                            self.callees.setdefault(entry, set()).add(handler)

    @staticmethod
    def _handlers(image: Any, data: bytes, table: int, size: int, every: Set[int]) -> List[int]:
        offset = image.va_to_off(table)
        if offset is None or offset < 0 or offset + size > len(data):
            return []
        found: List[int] = []
        gap = 0
        for index in range(TABLE_WORDS):
            start = offset + index * size
            if start + size > len(data):
                break
            word = int.from_bytes(data[start:start + size], "little")
            if word in every:
                found.append(word)
                gap = 0
            else:
                gap += 1
                if gap >= TABLE_GAP and found or gap >= TABLE_GAP * 2:
                    break
        return found if len(found) >= 2 else []

    def closure(self, entry: int, depth: int = DEPTH) -> Tuple[Set[str], Set[str], Set[int]]:
        seen, frontier = {entry}, {entry}
        for _ in range(depth):
            frontier = {c for f in frontier for c in self.callees.get(f, ()) if c not in seen}
            seen |= frontier
        apis = set().union(*(self.apis.get(f, set()) for f in seen))
        texts = set().union(*(self.strings.get(f, set()) for f in seen))
        return apis, texts, seen


def _fills_table(raw: Dict[str, Any], function: Dict[str, Any], graph: "_Graph") -> bool:
    """True for a dense run of API-pointer stores with no call among them (a hand-built import table), not a large
    function that calls many APIs (notepad's WinMain references 54)."""
    heads = set(function.get("heads") or ())
    if not heads or len(graph.apis.get(function["entry"], ())) < IAT_FILL_DENSITY * len(heads):
        return False
    named = {int(k): str(v) for k, v in (raw.get("named") or {}).items() if str(k).isdigit()}
    thunks = {f["entry"] for f in raw.get("functions") or () if f.get("thunk")}
    for source, target, kind in raw.get("references") or ():
        if source in heads and kind == "c" and (target in thunks or (target in named and (
                named[target].startswith(("PTR_", "__imp_")) or "::" in named[target]))):
            return False
    return True


def _body(image: Image, function: Dict[str, Any]) -> bytes:
    if image.kind != "pe" and not image.sections:
        return b""
    start = image.va_to_off(int(function["entry"]))
    end = image.va_to_off(int(function.get("end") or function["entry"]))
    if start < 0 or end <= start:
        return b""
    return image.data[start:min(end + 1, start + (1 << 20))]


def _hex(value: int) -> str:
    return "0x{0:X}".format(value)


def scan(raw_path: Path, data: bytes, is_dll: bool) -> Tuple[List[StaticFinding], Dict[str, Any]]:
    try:
        raw = json.loads(Path(raw_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], {}
    if "functions" not in raw:
        return [], {}
    graph = _Graph(raw, data)
    image = Image(data)
    findings: List[StaticFinding] = []
    facts: Dict[str, Any] = {}

    # 1. file -> executable memory (the deepest function that has the whole chain itself wins, else the caller)
    fills = sorted((len(graph.apis.get(f["entry"], ())), f["entry"]) for f in graph.functions
                   if len(graph.apis.get(f["entry"], ())) >= IAT_FILL_MIN and _fills_table(raw, f, graph))
    fillers = {entry for _count, entry in fills}
    if fills:
        count, entry = fills[-1]
        findings.append(StaticFinding("manual_map", "fills an import table by hand ({0} API pointers stored in one "
                                      "function): it maps a hidden image into memory itself instead of letting Windows "
                                      "load it".format(count), MANUAL_MAP_WEIGHT, _hex(entry)))
        facts["manual_map"] = _hex(entry)
    loaders: List[Tuple[int, Set[str], Set[str]]] = []
    for f in graph.functions:
        if f["entry"] in fillers:
            continue
        apis, texts, _seen = graph.closure(f["entry"], 1)
        if _seen & fillers:
            apis = set().union(*(graph.apis.get(item, set()) for item in _seen - fillers))
        if apis & FILE_READ and apis & ALLOC and apis & PROTECT and (apis & RUN or "ReadFile" in apis):
            loaders.append((f["entry"], apis, texts))
    if loaders:
        own = [item for item in loaders if graph.apis.get(item[0], set()) & PROTECT] or loaders
        entry, apis, _texts = min(own, key=lambda item: len(graph.closure(item[0], 1)[2]))
        chain = [sorted(apis & group)[0] for group in (FILE_READ, ALLOC, PROTECT, RUN) if apis & group]
        findings.append(StaticFinding("file_payload_exec", "reads a file into memory and makes it executable ({0}) "
                                      "- a file-based shellcode / payload loader".format(" -> ".join(chain)), 15, _hex(entry)))
        facts["payload_loader"] = _hex(entry)

    # 2. which file: a wildcard search next to the loader (same caller tree)
    carrier: Optional[Tuple[int, str]] = None
    for f in graph.functions:
        apis, texts, seen = graph.closure(f["entry"])
        if not apis & FIND:
            continue
        for text in texts:
            match = CARRIER.search(text)
            if match and (not loaders or any(item[0] in seen for item in loaders) or len(seen) > 1):
                carrier = (f["entry"], match.group(0))
                break
        if carrier and loaders and any(item[0] in seen for item in loaders):
            break
    if carrier:
        image_ext = carrier[1].split(".")[-1].lower() in IMAGE_EXT
        findings.append(StaticFinding("payload_carrier", "searches the folder for {0} files and loads one as its payload{1}".format(
            carrier[1], " (payload hidden in an image file)" if image_ext else ""), 8 if image_ext else 5, _hex(carrier[0])))
        facts["carrier"] = carrier[1]

    # 3. a DLL patching its host's code: GetModuleHandle + PE header walk + VirtualProtect + FlushInstructionCache
    if is_dll:
        for f in graph.functions:
            own = graph.apis.get(f["entry"], set())
            if not (own & MODULE and own & PROTECT and "FlushInstructionCache" in own) or own & FILE_READ:
                continue
            body = _body(image, f)
            headers = b"\x4d\x5a" in body and b"\x50\x45\x00\x00" in body
            findings.append(StaticFinding("host_code_patch", "patches the host process's code in memory ({0}{1}VirtualProtect, "
                                          "FlushInstructionCache): entry-point patch / hook of the EXE that loads this DLL".format(
                                              sorted(own & MODULE)[0] + ", ", "PE header walk, " if headers else ""),
                                          12 if headers else 8, _hex(f["entry"])))
            facts["host_patch"] = {"function": _hex(f["entry"]), "pe_header_walk": headers}
            break

    # 4. elevation: token check + ShellExecute "runas"
    for f in graph.functions:
        apis, texts, _seen = graph.closure(f["entry"], 1)
        if apis & SHELL and any(t.strip("\x00 p").lower() == "runas" or t.lower().endswith("runas") for t in texts):
            token = bool(apis & TOKEN)
            findings.append(StaticFinding("uac_relaunch", "relaunches elevated with ShellExecute \"runas\"{0}".format(
                " after a token elevation check" if token else ""), 8 if token else 5, _hex(f["entry"])))
            facts["uac_relaunch"] = _hex(f["entry"])
            break

    names = {item.category for item in findings}
    if is_dll and "host_code_patch" in names and ("file_payload_exec" in names or "payload_carrier" in names):
        # the host EXE is stopped at its entry point while the DLL runs a payload it reads from disk: a side-loading
        # hijack. Decisive however much library code (CRT, a bundled tool) surrounds it.
        findings.append(StaticFinding("side_loading", "side-loading hijack: patches the entry point of the EXE that loads "
                                      "it ({0}) and runs a payload read from a file ({1})".format(
                                          facts["host_patch"]["function"], facts.get("payload_loader") or "?"),
                                      20, facts["host_patch"]["function"]))
        names.add("side_loading")
        facts["subtype"] = "Loader (DLL side-loading)"
        facts["next_step"] = ("find the payload file next to the host program, decode it statically (the loader at {0}) "
                              "and triage it as a child".format(facts.get("payload_loader") or facts["host_patch"]["function"]))
    if "file_payload_exec" in names and "side_loading" not in names:
        where = "{0} payload".format(facts["carrier"]) if facts.get("carrier") else "payload file"
        facts["subtype"] = "Shellcode loader" + (", {0}".format(where) if facts.get("carrier") else "")
        facts["next_step"] = ("recover the {0} that sits next to the host program, decode it statically (recipe: the "
                              "decoder at {1}) and triage the result as a child".format(where, facts["payload_loader"]))
    return findings, facts
