"""Nim (L2 toolchain step): runtime markers, Nim module / source names, nimble packages, offensive libraries.

Reads the sample copy only. Nim binaries keep module file names (stack-trace strings like "fatal.nim", "io.nim",
mangled C file names "@m..@swinim@sinc@swinbase.nim.c") and the NimMain / NimMainModule entry chain.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

from engine.lang import LangResult
from engine.lang._bin import elide_user, suffix_strings

MAX_SCAN = 64 * 1024 * 1024
LIST_CAP = 400
RUNTIME = (b"NimMain", b"NimMainModule", b"NimMainInner", b"PreMain", b"PreMainInner", b"nimGC_setStackBottom",
           b"nimFrame", b"nim_program_result", b"systemInit", b"systemDatInit", b"nimRegisterGlobalMarker",
           b"fatal.nim", b"io.nim", b"system.nim", b"@mmain.nim", b"NimDestroyGlobals", b"nimLoadLibrary",
           b"nimGetProcAddr", b"SIGSEGV: Illegal storage access. (Attempt to read from nil?)")
NIM_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@.\\/:~-")
MANGLED = re.compile(rb"@m[A-Za-z0-9_@.\-]{2,200}")
NIMBLE = re.compile(rb"\.nimble[\\/]pkgs2?[\\/]([A-Za-z0-9_\-]+?)-([0-9][0-9A-Za-z.\-]*?)(?:-[0-9a-f]{40})?[\\/]")
STD_MODULES = set("""system fatal io ansi_c excpt alloc gc orc arc memory dollars strmantle assertions iterators
widestrs syncio osalloc threadlocalstorage exceptions chcks indexerrors integerops arithmetics comparisons
seqs_v2 strs_v2 cyclebreaker sysstr hti ctypes coro schubfach dragonbox formatfloat repr_v2 os osproc strutils
strformat streams times tables sets hashes math sequtils parseutils unicode json net nativesockets httpclient
asyncdispatch asyncnet uri base64 random oserrors ospaths2 osfiles osdirs oscommon paths envvars cmdline
typetraits options macros winlean posix monotimes algorithm terminal bitops endians heapqueue lists
deques critbits md5 sha1 cstrutils pathnorm strbasics rtarrays digitsutils since private""".split())

#: substring (lower case) of a module path / package name -> (weight, what)
OFFENSIVE: Tuple[Tuple[str, int, str], ...] = (
    ("winim", 3, "winim (complete Win32 API bindings; common in Nim malware)"),
    ("nimcrypt", 6, "NimCrypt / NimCrypt2 PE packer"),
    ("nimprotect", 5, "NimProtect string protection"),
    ("nimlinewhispers", 6, "NimlineWhispers direct syscalls"),
    ("nimvoke", 5, "nimvoke dynamic invocation / syscalls"),
    ("offensivenim", 6, "OffensiveNim techniques"),
    ("dinvoke", 5, "dynamic invocation"),
    ("runpe", 6, "RunPE process hollowing"),
    ("shellcode", 5, "shellcode loader module"),
    ("syscalls", 4, "syscall stubs"),
    ("strenc", 3, "string encryption"),
    ("amsi", 4, "AMSI tampering module"),
    ("etw", 3, "ETW tampering module"),
    ("winim/clr", 4, "in-process CLR hosting (winim/clr)"),
    ("ptr_math", 1, "pointer arithmetic helper (common in loaders)"),
    ("nimhollow", 6, "process hollowing"),
)


def _demangle(name: str) -> str:
    """'@m..@swinim@sinc@swinbase.nim.c' -> '../winim/inc/winbase.nim'."""
    out = name[2:] if name.startswith("@m") else name
    out = out.replace("@s", "/").replace("@c", ":").replace("@d", "-")
    return out[:-2] if out.endswith(".c") else out


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    head = data[:MAX_SCAN]
    runtime = [m.decode("latin-1") for m in RUNTIME if m in head]
    if not runtime and b".nim" not in head:
        return None
    modules: List[str] = []
    user_folder = False
    for m in MANGLED.finditer(head):
        raw = m.group(0).decode("latin-1")
        if ".nim" in raw:
            name = _demangle(raw)
            if name not in modules:
                modules.append(name)
        if len(modules) > 5000:
            break
    for raw in suffix_strings(head, b".nim", NIM_CHARS, 240, 50000):
        name = _demangle(raw[raw.find("@m"):]) if "@m" in raw else raw
        name, had_user = elide_user(name)
        user_folder = user_folder or had_user
        if len(name) > 4 and name not in modules:
            modules.append(name)
    packages = {}
    for m in NIMBLE.finditer(head):
        packages.setdefault(m.group(1).decode("latin-1"), m.group(2).decode("latin-1"))
    nim_files = sum(1 for n in modules if ".nim" in n)
    if not packages and not (len(runtime) >= 2 or runtime and nim_files or nim_files >= 3):
        return None

    def stem(path: str) -> str:
        return re.split(r"[\\/]", path)[-1].split(".nim")[0]

    author = [n for n in modules if stem(n) not in STD_MODULES and "/lib/" not in n.replace("\\", "/")
              and ".nimble" not in n and "/nim-" not in n.replace("\\", "/")]
    result = LangResult("nim")
    result.facts = {"runtime_markers": runtime, "modules": modules[:LIST_CAP], "module_count": len(modules),
                    "author_modules": author[:LIST_CAP], "nimble_packages": [{"package": k, "version": v}
                                                                            for k, v in sorted(packages.items())],
                    "user_folder_in_paths": user_folder}
    result.lines.append("Nim runtime markers: " + ", ".join(runtime[:8]) + (" ..." if len(runtime) > 8 else ""))
    if modules:
        result.lines.append("{0} Nim module name(s), {1} not std, e.g. {2}".format(len(modules), len(author),
                                                                                    ", ".join(author[:5] or modules[:5])))
    if packages:
        result.lines.append("nimble packages: " + ", ".join("{0}-{1}".format(k, v) for k, v in sorted(packages.items())[:12]))
    pool = [n.lower().replace("\\", "/") for n in modules] + [k.lower() for k in packages]
    for needle, weight, what in OFFENSIVE:
        hits = [p for p in pool if needle in p]
        if needle in ("amsi", "etw", "syscalls", "shellcode", "runpe", "dinvoke"):
            hits = [p for p in hits if needle in stem(p)]
        if hits:
            result.findings.append(StaticFinding("offensive_dependency", "Nim module/package {0}: {1}".format(
                hits[0][:120], what), weight, "nim module names"))
    result.strings = list(dict.fromkeys(author[:3000] + ["{0} {1}".format(k, v) for k, v in packages.items()]
                                        + modules[:2000]))
    result.next_step = ("Ghidra: follow NimMain -> NimMainInner -> NimMainModule (the main module's top-level code) "
                        "and the author modules above; Nim strings are NimStringDesc (length-prefixed), and winim "
                        "calls go through the import table or nimGetProcAddr")
    return result
