"""Rust (L2 toolchain step): rustc commit, toolchain, crate list, project source paths, offensive crates.

Reads the sample copy only. Rust keeps panic locations (source paths) in release builds: cargo registry paths give the
crate list with versions, the remaining .rs paths are the author's project. User-folder names are elided.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

from engine.lang import LangResult
from engine.lang._bin import elide_user

MAX_SCAN = 64 * 1024 * 1024
LIST_CAP = 400

RUSTC = re.compile(rb"/rustc/([0-9a-f]{40})/")
TOOLCHAIN = re.compile(rb"[\\/]\.rustup[\\/]toolchains[\\/]([A-Za-z0-9_.\-]{3,80})[\\/]")
PATH_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:\\/~-")
CRATE = re.compile(r"[\\/]\.cargo[\\/]registry[\\/]src[\\/][^\\/]+[\\/]([A-Za-z0-9_\-]+)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?"
                   r"(?:\+[0-9A-Za-z.]+)?)[\\/]")
GIT_CRATE = re.compile(r"[\\/]\.cargo[\\/]git[\\/]checkouts[\\/]([A-Za-z0-9_\-]+?)-[0-9a-f]{6,16}[\\/]")
ANY_CRATE = re.compile(r"([A-Za-z0-9_\-]+)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)[\\/]src[\\/]")
VENDOR_CRATE = re.compile(r"(?:^|[\\/])vendor[\\/]([A-Za-z0-9_\-]+)[\\/]src[\\/]")
DRIVE = re.compile(r"[A-Za-z]:[\\/]")
REL_ROOT = re.compile(r"(?:crates|src|examples|benches|tests|bin)[\\/]")

#: crate name -> (weight, what it is)
OFFENSIVE: Dict[str, Tuple[int, str]] = {
    "litcrypt": (3, "compile-time string encryption"),
    "litcrypt2": (3, "compile-time string encryption"),
    "obfstr": (3, "string obfuscation"),
    "goldberg": (4, "code / string obfuscation macros"),
    "cryptify": (3, "string obfuscation"),
    "syscalls": (4, "direct syscalls"),
    "rust_syscalls": (5, "direct / indirect syscalls"),
    "freshycalls": (5, "direct syscalls (FreshyCalls)"),
    "hellsgate": (5, "Hell's Gate syscalls"),
    "halos_gate": (5, "Halo's Gate syscalls"),
    "dinvoke": (5, "dynamic invocation / manual mapping"),
    "dinvoke_rs": (5, "dynamic invocation / manual mapping"),
    "memexec": (6, "in-memory PE execution"),
    "memorymodule": (5, "in-memory DLL loading"),
    "memory-module-sys": (5, "in-memory DLL loading"),
    "rustpacker": (6, "shellcode packer"),
    "coffeeldr": (6, "BOF loader"),
    "coffee-ldr": (6, "BOF loader"),
    "clroxide": (5, "in-process CLR hosting"),
    "screenshots": (2, "screen capture"),
    "screenshot-rs": (2, "screen capture"),
    "rdev": (2, "global keyboard / mouse events"),
    "device_query": (2, "keyboard / mouse state"),
    "inputbot": (2, "global input hooks"),
    "clipboard-win": (1, "clipboard access"),
    "whoami": (1, "user / host discovery"),
    "include-crypt": (3, "encrypted embedded files"),
    "ntapi": (1, "native NT API bindings"),
}


def _rs_paths(head: bytes, limit: int = 200000):
    """Every '<path chars>.rs' string: find '.rs', walk back over path characters (no regex backtracking)."""
    pos, n = 0, 0
    while n < limit:
        pos = head.find(b".rs", pos)
        if pos < 0:
            return
        end = pos + 3
        pos = end
        if end < len(head) and (head[end] in PATH_CHARS and head[end] not in b".\\/:~-"):
            continue
        start = end - 3
        floor = max(0, start - 300)
        while start > floor and head[start - 1] in PATH_CHARS:
            start -= 1
        n += 1
        yield head[start:end].decode("latin-1")


def _clean(path: str) -> str:
    m = DRIVE.search(path)
    if m:
        return path[m.start():]
    for prefix in ("/home/", "/Users/", "/root/", "/rustc/", "/tmp/"):
        pos = path.find(prefix)
        if pos >= 0:
            return path[pos:]
    first_sep = min([i for i in (path.find("\\"), path.find("/")) if i >= 0] or [len(path)])
    m = REL_ROOT.search(path)
    if m and 0 < m.start() <= first_sep:
        return path[m.start():]
    return path.lstrip("./\\") if path[:1] in "./\\" else path


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    head = data[:MAX_SCAN]
    commits = sorted({m.group(1).decode() for m in RUSTC.finditer(head)})
    toolchains = sorted({m.group(1).decode() for m in TOOLCHAIN.finditer(head)})
    crates: Dict[str, str] = {}
    project: List[str] = []
    user_folder = False
    std_paths = 0
    for raw in _rs_paths(head):
        if len(raw) < 4:
            continue
        path = _clean(raw)
        c = CRATE.search(path)
        if c:
            crates.setdefault(c.group(1), c.group(2))
            continue
        c = GIT_CRATE.search(path) or VENDOR_CRATE.search(path)
        if c:
            crates.setdefault(c.group(1), "git" if "checkouts" in path else "vendored")
            continue
        low = path.lower()
        if "://" in path or low.endswith("docs.rs"):
            continue
        if "rust/deps" in low.replace("\\", "/"):
            std_paths += 1
            continue
        c = ANY_CRATE.search(path)
        if c:
            crates.setdefault(c.group(1), c.group(2))
            continue
        if "/rustc/" in path or "rustlib" in low or low.startswith(("library/", "library\\")) or ".rustup" in low:
            std_paths += 1
            continue
        if ".cargo" in low or low.startswith(("http", "\\fi")) or path.count(".") > 3 and "/" not in path and "\\" not in path:
            continue
        if not ("/" in path or "\\" in path or path.endswith(("main.rs", "lib.rs"))):
            continue
        clean, had_user = elide_user(path)
        user_folder = user_folder or had_user
        if clean not in project:
            project.append(clean)
        if len(project) >= 5000:
            break
    if not commits and not crates and not toolchains and not project:
        return None
    result = LangResult("rust")
    crate_list = [{"crate": k, "version": crates[k]} for k in sorted(crates)]
    result.facts = {"rustc_commits": commits, "toolchains": toolchains, "crates": crate_list[:2000],
                    "crate_count": len(crate_list), "project_paths": project[:LIST_CAP], "project_path_count": len(project),
                    "std_paths": std_paths, "user_folder_in_paths": user_folder}
    if commits:
        result.lines.append("rustc commit " + ", ".join(c[:12] for c in commits[:3]) + (" (+{0})".format(len(commits) - 3)
                                                                                        if len(commits) > 3 else ""))
    if toolchains:
        result.lines.append("rustup toolchain " + ", ".join(toolchains[:3]))
    if crate_list:
        result.lines.append("{0} crate(s) from cargo paths: {1}".format(
            len(crate_list), ", ".join("{0}-{1}".format(c["crate"], c["version"]) for c in crate_list[:12])
            + (" ..." if len(crate_list) > 12 else "")))
    if project:
        result.lines.append("{0} project source path(s) (panic locations), e.g. {1}{2}".format(
            len(project), ", ".join(project[:4]), "; build path contains a user folder" if user_folder else ""))

    for name in sorted(crates):
        key = name.lower()
        hit = OFFENSIVE.get(key) or OFFENSIVE.get(key.replace("_", "-")) or OFFENSIVE.get(key.replace("-", "_"))
        if hit:
            result.findings.append(StaticFinding("offensive_dependency", "Rust crate {0}-{1}: {2}".format(
                name, crates[name], hit[1]), hit[0], "rust cargo path"))
    low = {k.lower() for k in crates}
    if "sysinfo" in low and ({"screenshots", "screenshot-rs", "xcap"} & low):
        result.findings.append(StaticFinding("offensive_dependency", "Rust crates sysinfo + screen capture together "
                                             "(host discovery and screenshots)", 2, "rust cargo path"))

    result.strings = list(dict.fromkeys(["{0} {1}".format(c["crate"], c["version"]) for c in crate_list]
                                        + project[:3000] + toolchains + commits))
    result.next_step = ("Demangle symbols (rustfilt / Ghidra Rust demangler); start from main -> std::rt::lang_start "
                        "target and the functions whose panic locations are the project paths above, skip core/alloc/std "
                        "and the listed crates")
    return result
