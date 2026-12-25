"""Write ``annotations.json`` into a case's saved Ghidra project (comments, names, bookmarks).

Runs under the Ghidra MCP venv, like ``engine\\ghidra\\export_overview.py``:

    <mcp-venv>\\python.exe -I apply_annotations.py --project-dir D --annotations A.json
                                                    [--program sample.bin] [--ghidra-install-dir G] [--patch]

All changes are one transaction: an error rolls everything back and nothing is saved. Existing comments are kept and
extended, names an analyst or Ghidra's analysis gave are never replaced, and running it twice changes nothing.
Byte patches become bookmarks; ``--patch`` also applies them, only where the original bytes still match. This changes
the program inside the Ghidra project, never the sample file. No sample code is executed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

CATEGORY = "malnex"
DEFAULT_NAME = re.compile(r"^(FUN|LAB|DAT|PTR|SUB|UNK|EXT|BYTE|DWORD|QWORD|thunk_FUN)_.*[0-9A-Fa-f]{4,}$")


def _prune_sys_path() -> None:
    for entry in list(sys.path):
        try:
            if (Path(entry or ".") / "ghidra" / "Ghidra" / "application.properties").exists():
                sys.path.remove(entry)
        except OSError:
            pass


def _eol():
    try:
        from ghidra.program.model.listing import CommentType

        return CommentType.EOL
    except ImportError:
        from ghidra.program.model.listing import CodeUnit

        return CodeUnit.EOL_COMMENT


def _signed(data: bytes):
    import jpype

    return jpype.JArray(jpype.JByte)([value - 256 if value > 127 else value for value in data])


def annotate(program, items, patch: bool) -> dict:
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType

    listing, memory, symbols = program.getListing(), program.getMemory(), program.getSymbolTable()
    bookmarks = program.getBookmarkManager()
    space = program.getAddressFactory().getDefaultAddressSpace()
    eol, done = _eol(), Counter()

    def comment(address, text: str) -> None:
        unit = listing.getCodeUnitContaining(address)
        target = unit.getMinAddress() if unit is not None else address
        current = listing.getComment(eol, target)
        current = str(current) if current is not None else ""
        if text in current:
            done["unchanged"] += 1
            return
        listing.setComment(target, eol, (current + "\n" + text) if current else text)
        done["comments"] += 1

    def bookmark(address, kind: str, text: str) -> None:
        category = "{0}: {1}".format(CATEGORY, kind)
        old = bookmarks.getBookmark(address, "Note", category)
        if old is not None and str(old.getComment()) == text:
            done["unchanged"] += 1
            return
        bookmarks.setBookmark(address, "Note", category, text)
        done["bookmarks"] += 1

    for item in items:
        address = space.getAddress(int(str(item["address"]), 16))
        if not memory.contains(address):
            done["outside_memory"] += 1
            continue
        text = "[{0}] {1}".format(item.get("tag", "INFERRED"), str(item["value"])[:1000])
        if item["action"] == "comment":
            comment(address, text)
        elif item["action"] == "bookmark":
            bookmark(address, item["kind"], text)
        elif item["action"] == "name":
            symbol = symbols.getPrimarySymbol(address)
            wanted = str(item["value"])
            if symbol is not None and str(symbol.getName()) == wanted:
                done["unchanged"] += 1
            elif symbol is None or symbol.isDynamic() or DEFAULT_NAME.match(str(symbol.getName())):
                if symbol is None or symbol.isDynamic():
                    symbols.createLabel(address, wanted, SourceType.ANALYSIS).setPrimary()
                else:
                    symbol.setName(wanted, SourceType.ANALYSIS)
                done["names"] += 1
            else:
                done["names_kept"] += 1
        elif item["action"] == "patch":
            original, replacement = bytes.fromhex(item["original"]), bytes.fromhex(item["replacement"])
            if not original or len(original) != len(replacement):
                done["patches_refused"] += 1
                continue
            bookmark(address, "patch", "{0}: {1} -> {2}".format(text, original.hex(" "), replacement.hex(" ")))
            if not patch:
                continue
            end = address.add(len(original) - 1)
            here = bytes(memory.getByte(address.add(i)) & 0xFF for i in range(len(original))) if memory.contains(end) else b""
            if here == replacement:
                done["unchanged"] += 1
            elif here != original:
                done["patches_refused"] += 1
            else:
                last = listing.getCodeUnitContaining(end)
                stop = last.getMaxAddress() if last is not None else end
                listing.clearCodeUnits(address, stop, False)
                memory.setBytes(address, _signed(replacement))
                DisassembleCommand(AddressSet(address, stop), None, True).applyTo(program)
                done["patches"] += 1
        else:
            done["unknown_action"] += 1
    return dict(done)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project-dir", required=True)
    parser.add_argument("--annotations", required=True)
    parser.add_argument("--program", default="sample.bin")
    parser.add_argument("--ghidra-install-dir", default="")
    parser.add_argument("--patch", action="store_true")
    args = parser.parse_args()
    items = json.loads(Path(args.annotations).read_text(encoding="utf-8"))["items"]
    _prune_sys_path()
    import pyghidra

    pyghidra.start(verbose=False, install_dir=Path(args.ghidra_install_dir) if args.ghidra_install_dir else None)
    from ghidra.base.project import GhidraProject

    project = GhidraProject.openProject(str(Path(args.project_dir).resolve()), "case")
    try:
        program = project.openProgram("/", args.program, False)
        ok = False
        tx = program.startTransaction("malnex annotations")
        try:
            result = annotate(program, items, args.patch)
            ok = True
        finally:
            program.endTransaction(tx, ok)
        if set(result) - {"unchanged", "names_kept", "outside_memory", "patches_refused", "unknown_action"}:
            project.save(program)
        project.close(program)
    finally:
        project.close()
    print(json.dumps(dict(result, ok=True)), flush=True)
    return 0


if __name__ == "__main__":
    # the JVM leaves non-daemon threads behind: leave without waiting for them (see export_overview.py)
    code = 1
    try:
        code = main()
    except Exception as exc:
        print("{0}: {1}".format(type(exc).__name__, exc), file=sys.stderr)
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)