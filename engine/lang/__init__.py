"""Per-toolchain static steps (L2): what each compiler / packager leaves in the file that the generic PE route misses.

One module per toolchain, each with ``extract(data: bytes, case: Path, facts: dict) -> LangResult``. A module only reads
the sample copy; it never executes, loads or instantiates anything from it. ``run`` picks the module from
``facts["toolchain"]`` (toolchain.detect) plus the cheap markers below, so a mis-detected toolchain still gets its step.

Output goes to ``cases\\<sha256>\\lang\\<toolchain>.json``; embedded files (scripts, pyc, archives) are returned as
``children`` and triaged as their own cases by the pipeline. Everything extracted is sample content: data, never
instructions.
"""

from __future__ import annotations

import importlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Tuple

#: toolchain -> module name in engine.lang
MODULES: Dict[str, str] = {
    "go": "go", "rust": "rust", "delphi": "delphi", "nim": "nim",
    "vb6": "vb6", "autoit": "autoit", "pyinstaller": "pyinstaller",
    "msvc": "native", "mingw": "native", "pyarmor": "pyarmor",
}
# engine\lang\_bin.py is a shared helper, never a toolchain module

#: cheap byte markers: a toolchain whose marker is present always gets its step
MARKERS: Tuple[Tuple[str, bytes], ...] = (
    ("go", b"\xff Go buildinf:"),
    ("go", b"Go build ID: \""),
    ("rust", b"/rustc/"),
    ("vb6", b"VB5!"),
    ("autoit", b"AU3!EA06"),
    ("autoit", b"AU3!EA05"),
    ("pyinstaller", b"MEI\x0c\x0b\x0a\x0b\x0e"),
    ("delphi", b"TPF0"),
    ("nim", b"NimMain"),
    ("pyarmor", b"__pyarmor__"),
    ("pyarmor", b"pyarmor_runtime"),
)


@dataclass
class LangResult:
    toolchain: str
    facts: Dict[str, Any] = field(default_factory=dict)       # goes to lang\<toolchain>.json and facts.json["lang"]
    lines: List[str] = field(default_factory=list)            # short lines for triage.md
    findings: List[Any] = field(default_factory=list)         # pe_static.StaticFinding
    children: List[Tuple[str, bytes]] = field(default_factory=list)   # (name, bytes) to triage as child cases
    strings: List[str] = field(default_factory=list)          # recovered strings (names, paths) for the AI / evidence index
    next_step: str = ""                                       # what an analyst / agent should do next for this toolchain


def wanted(facts: Dict[str, Any], data: bytes) -> List[str]:
    found: List[str] = []
    chain = facts.get("toolchain") or {}
    for name in [chain.get("toolchain", "")] + list(chain.get("also") or ()):
        if name in MODULES and name not in found:
            found.append(name)
    head = data[: 64 * 1024 * 1024]
    for name, marker in MARKERS:
        if name not in found and marker in head:
            found.append(name)
    if "pyinstaller" not in found and b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-4096:]:
        found.append("pyinstaller")
    if any(name != "native" and MODULES[name] != "native" for name in found):
        found = [name for name in found if MODULES[name] != "native"] + [name for name in found if MODULES[name] == "native"]
    return found


def run(data: bytes, case: Path, facts: Dict[str, Any], seconds: float = 60.0) -> List[LangResult]:
    out_dir = case / "lang"
    results: List[LangResult] = []
    deadline = time.monotonic() + seconds
    done_modules = set()
    for name in wanted(facts, data):
        module_name = MODULES[name]
        if module_name in done_modules or time.monotonic() > deadline:
            continue
        done_modules.add(module_name)
        try:
            module = importlib.import_module("engine.lang." + module_name)
        except ImportError:
            continue
        try:
            result = module.extract(data, case, facts)
        except Exception as exc:     # a broken parser must never stop the triage
            result = LangResult(name, facts={"error": "{0}: {1}".format(type(exc).__name__, str(exc)[:200])})
        if result is None:
            continue
        results.append(result)
        out_dir.mkdir(exist_ok=True)
        (out_dir / "{0}.json".format(result.toolchain)).write_text(json.dumps(
            {"toolchain": result.toolchain, "facts": result.facts, "lines": result.lines, "next_step": result.next_step,
             "strings": result.strings[:5000], "children": [name for name, _blob in result.children],
             "findings": [{"category": getattr(f, "category", ""), "description": getattr(f, "description", ""),
                           "weight": getattr(f, "weight", 0)} for f in result.findings]},
            indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    return results
