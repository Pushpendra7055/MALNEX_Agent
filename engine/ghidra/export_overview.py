"""Headless Ghidra export for malnex (L2).

Runs under the Ghidra MCP venv (it has pyghidra), never inside the engine process:

    <mcp-venv>\\python.exe -I export_overview.py --sample S --project-dir D --out raw.json
                                                 [--ghidra-install-dir G] [--timeout-seconds N]

Imports the sample into a Ghidra project in the case folder, runs auto-analysis
(Function ID included), and writes one JSON with what the engine's IDA shim needs:
memory blocks, entry points, functions (instruction addresses, flags), references,
strings and named symbols. The sample is only parsed by Ghidra's loaders; nothing
from it is executed. The analysed program is saved in the project so the AI stage
can open it later (project.program.open_existing).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

FORMAT_VERSION = 1
DEFAULT_NAME = re.compile(r"^(FUN|LAB|DAT|PTR|SUB|UNK|EXT|thunk_FUN)_[0-9A-Fa-f]+$")


def _prune_sys_path() -> None:
    # Same guard as the MCP backend: a folder holding a "ghidra" install confuses pyghidra's import hook.
    for entry in list(sys.path):
        try:
            if (Path(entry or ".") / "ghidra" / "Ghidra" / "application.properties").exists():
                sys.path.remove(entry)
        except OSError:
            pass


def _off(address) -> int:
    return int(address.getOffset()) & 0xFFFFFFFFFFFFFFFF


def _name(function, entry_offset: int, pe_entry: int) -> str:
    raw = str(function.getName(True)) if not function.getParentNamespace().isGlobal() else str(function.getName())
    if raw.startswith("FUN_") or raw.startswith("thunk_FUN_"):
        return "sub_{0:X}".format(entry_offset)
    if entry_offset == pe_entry and raw == "entry":
        return "start"
    return raw


def export(sample: Path, project_dir: Path, out: Path, timeout_seconds: int) -> dict:
    from java.io import File  # noqa: E402  (JVM is up)
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager
    from ghidra.base.project import GhidraProject
    from ghidra.framework.model import ProjectLocator
    from ghidra.program.model.data import StringDataInstance
    from ghidra.program.util import DefinedDataIterator, GhidraProgramUtilities
    from ghidra.util.task import TaskMonitor, TimeoutTaskMonitor
    from java.util.concurrent import TimeUnit

    project_dir.mkdir(parents=True, exist_ok=True)
    project_name = "case"
    locator = ProjectLocator(str(project_dir), project_name)
    project = (GhidraProject.openProject(str(project_dir), project_name) if locator.exists()
               else GhidraProject.createProject(str(project_dir), project_name, False))
    program_name = sample.name
    started = time.monotonic()
    analysis_log = ""
    try:
        existing = project.getRootFolder().getFile(program_name)
        if existing is not None:
            program = project.openProgram("/", program_name, False)
            analysed = True
        else:
            program = project.importProgram(File(str(sample)))
            if program is None:
                raise RuntimeError("Ghidra could not import the sample")
            analysed = False
        if not analysed:
            monitor = TimeoutTaskMonitor.timeoutIn(timeout_seconds, TimeUnit.SECONDS, TaskMonitor.DUMMY)
            tx = program.startTransaction("malnex analysis")
            try:
                manager = AutoAnalysisManager.getAnalysisManager(program)
                manager.initializeOptions()
                manager.reAnalyzeAll(None)
                manager.startAnalysis(monitor)
                GhidraProgramUtilities.markProgramAnalyzed(program)
                analysis_log = str(manager.getMessageLog().toString())[:4000]
            finally:
                program.endTransaction(tx, True)
            project.saveAs(program, "/", program_name, True)
        analysis_seconds = round(time.monotonic() - started, 1)

        listing = program.getListing()
        memory = program.getMemory()
        symbols = program.getSymbolTable()
        refs = program.getReferenceManager()
        functions_mgr = program.getFunctionManager()
        bookmarks = program.getBookmarkManager()
        language = program.getLanguage()

        blocks = []
        for block in memory.getBlocks():
            if not block.getStart().isMemoryAddress() or block.isOverlay():
                continue
            blocks.append({
                "name": str(block.getName()), "start": _off(block.getStart()), "end": _off(block.getEnd()) + 1,
                "read": bool(block.isRead()), "write": bool(block.isWrite()), "execute": bool(block.isExecute()),
                "initialized": bool(block.isInitialized()),
            })

        entries = []
        for address in symbols.getExternalEntryPointIterator():
            if not address.isMemoryAddress():
                continue
            symbol = symbols.getPrimarySymbol(address)
            entries.append({"address": _off(address), "name": str(symbol.getName()) if symbol else ""})

        image_base = _off(program.getImageBase())
        pe_entry = -1
        for item in entries:
            if item["name"] == "entry":
                pe_entry = item["address"]

        functions = []
        instruction_total = 0
        for function in functions_mgr.getFunctions(True):
            if function.isExternal():
                continue
            entry = function.getEntryPoint()
            entry_offset = _off(entry)
            body = function.getBody()
            heads = []
            for instruction in listing.getInstructions(body, True):
                heads.append(_off(instruction.getAddress()))
            instruction_total += len(heads)
            fid = any("Function ID" in str(mark.getCategory()) for mark in bookmarks.getBookmarks(entry))
            thunked = function.getThunkedFunction(False) if function.isThunk() else None
            functions.append({
                "entry": entry_offset,
                "name": _name(function, entry_offset, pe_entry),
                "end": _off(body.getMaxAddress()) + 1,
                "thunk": bool(function.isThunk()),
                "thunk_target": str(thunked.getName()) if thunked is not None else "",
                "library": fid,
                "xrefs_to": int(refs.getReferenceCountTo(entry)),
                "heads": heads,
            })

        references = []
        for instruction in listing.getInstructions(True):
            source = _off(instruction.getAddress())
            for ref in instruction.getReferencesFrom():
                target = ref.getToAddress()
                if target is None or not target.isMemoryAddress():
                    continue
                kind = ref.getReferenceType()
                if kind.isFallthrough():
                    continue
                references.append([source, _off(target), "c" if kind.isCall() else ("j" if kind.isJump() else "d")])

        strings = []
        for data in DefinedDataIterator.byDataInstance(
                program, lambda item: StringDataInstance.getStringDataInstance(item) != StringDataInstance.NULL_INSTANCE):
            instance = StringDataInstance.getStringDataInstance(data)
            value = instance.getStringValue()
            if value is None:
                continue
            strings.append({"address": _off(data.getAddress()), "value": str(value)})

        named = {}
        for symbol in symbols.getAllSymbols(True):
            address = symbol.getAddress()
            if not address.isMemoryAddress():
                continue
            text = str(symbol.getName())
            if DEFAULT_NAME.match(text) or text.startswith("s_") or text.startswith("u_"):
                continue
            named.setdefault(str(_off(address)), text)
            if len(named) >= 200000:
                break

        result = {
            "format_version": FORMAT_VERSION,
            "sample": str(sample),
            "program": {
                "name": program_name,
                "language_id": str(language.getLanguageID()),
                "processor": str(language.getProcessor()),
                "bitness": int(language.getDefaultSpace().getSize()),
                "image_base": image_base,
                "executable_format": str(program.getExecutableFormat()),
                "compiler": str(program.getCompilerSpec().getCompilerSpecID()),
            },
            "analysis": {"seconds": analysis_seconds, "log": analysis_log, "reused_project": analysed},
            "blocks": blocks,
            "entry_points": entries,
            "functions": functions,
            "references": references,
            "strings": strings,
            "named": named,
            "counts": {"functions": len(functions), "instructions": instruction_total,
                       "references": len(references), "strings": len(strings)},
        }
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, separators=(",", ":")), encoding="utf-8")
        project.close(program)
        return result["counts"]
    finally:
        project.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample", required=True)
    parser.add_argument("--project-dir", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--ghidra-install-dir", default="")
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    parser.add_argument("--max-heap-mb", type=int, default=0, help="JVM -Xmx in MiB (0: the JVM default, 1/4 of RAM)")
    args = parser.parse_args()
    _prune_sys_path()
    from pyghidra.launcher import HeadlessPyGhidraLauncher

    launcher = HeadlessPyGhidraLauncher(verbose=False,
                                        install_dir=Path(args.ghidra_install_dir) if args.ghidra_install_dir else None)
    if args.max_heap_mb > 0:
        launcher.add_vmargs("-Xmx{0}m".format(args.max_heap_mb))
    launcher.start()
    # Some analyzers (WindowsResourceReference) look up Ghidra scripts; headless mode needs the bundle host.
    from ghidra.app.script import GhidraScriptUtil

    GhidraScriptUtil.acquireBundleHostReference()
    try:
        counts = export(Path(args.sample).resolve(), Path(args.project_dir).resolve(), Path(args.out).resolve(),
                        args.timeout_seconds)
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
    print(json.dumps({"ok": True, "counts": counts}), flush=True)
    return 0


if __name__ == "__main__":
    # The bundle host and analysis leave non-daemon JVM threads behind; the output is complete and
    # flushed here, so leave without waiting for them (a normal exit would hang indefinitely).
    code = 1
    try:
        code = main()
    except BaseException as exc:  # os._exit below skips the interpreter's own traceback print
        import traceback

        traceback.print_exc()
        name = type(exc).__name__
        if "OutOfMemory" in name or "OutOfMemory" in str(exc):
            print("MALNEX: Ghidra ran out of memory (raise ghidra.max_heap_mb or run fewer batch workers)",
                  file=sys.stderr)
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)
