"""PyArmor 8.0 - 9.2.x protected Python: static unpack with Pyarmor-Static-Unpack-1shot (``runtime\\pyarmor1shot``).

The tool reads the armored data and the ``pyarmor_runtime`` file as bytes (key and nonce), decrypts the code objects
and disassembles / decompiles them with its own pycdc build. Nothing from the sample is imported or executed. It runs
as a separate ``python -I`` process on a folder under the case.

``unpack_folder`` is shared: the PyInstaller step calls it on its extraction, the non-PE route on a script's folder.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from engine.lang import LangResult

MARKERS = (b"__pyarmor__", b"pyarmor_runtime", b"__pyarmor_enter_", b"PY00")
MAX_OUTPUT_FILES = 600
MAX_MERGED = 6 * 1024 * 1024
PARTIAL = ("# WARNING: Decompyle incomplete", "Unsupported opcode", "Unsupported Node type", "Error decompyling")


def _tools() -> Dict[str, Any]:
    from engine import toolpaths
    from engine.config import read_raw

    configured = (read_raw().get("tools") or {}).get("pyarmor_1shot", "")
    return {"pyarmor_1shot": toolpaths.find("pyarmor_1shot", configured)}


def armored(data: bytes) -> bool:
    return b"__pyarmor__" in data or b"pyarmor_runtime" in data or b"__pyarmor_enter_" in data


_HEADER = re.compile(rb"PY(\d{6})")


def armor_header(data: bytes) -> str:
    """``"PY" + 6 digits`` (Pyarmor 8.0 - 9.2.x, supported by 1shot), ``"PYARMOR"`` (Pyarmor 7 or older: not supported)
    or ``""`` when no armored data header is found."""
    match = _HEADER.search(data)
    if match:
        return "PY" + match.group(1).decode("ascii")
    if b"PYARMOR" in data or b"pytransform" in data:
        return "PYARMOR"
    return ""


def unpack_folder(folder: Path, out: Path, timeout: int = 240, runtime: Optional[Path] = None) -> Dict[str, Any]:
    """Run 1shot on ``folder`` (a dedicated folder: armored scripts plus their ``pyarmor_runtime``), results in ``out``.

    ``runtime``: the pyarmor_runtime .pyd / .so passed with ``-r`` so 1shot reads the AES key and nonce from it (it is
    only read, never loaded). ``{"status", "sources": [paths of .py], "disassembly": [paths], "note"}``."""
    shot = str(_tools().get("pyarmor_1shot") or "")
    if not shot or not Path(shot).is_file():
        return {"status": "unavailable", "sources": [], "disassembly": [], "note": "PyArmor unpacker missing: run setup.bat"}
    out.mkdir(parents=True, exist_ok=True)
    python = sys.executable
    # not -I: shot.py imports its sibling modules (detect, runtime, util), which -I (-P) would hide
    command = [python, "-E", "-s", shot, str(folder), "-o", str(out), "--no-banner", "--concurrent", "2"]
    if runtime is not None and Path(runtime).is_file():
        command[5:5] = ["-r", str(runtime)]
    try:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, cwd=str(out),
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "sources": [], "disassembly": [], "note": "1shot did not finish in {0}s".format(timeout)}
    except OSError as exc:
        return {"status": "error", "sources": [], "disassembly": [], "note": str(exc)[:200]}
    produced = sorted(path for path in out.rglob("*.1shot.*") if path.is_file())
    sources = [str(path) for path in produced if path.name.endswith(".cdc.py")][:MAX_OUTPUT_FILES]
    disassembly = [str(path) for path in produced if path.name.endswith(".das")][:MAX_OUTPUT_FILES]
    status = "ok" if sources or disassembly else "nothing decrypted"
    note = "" if status == "ok" else (done.stderr or done.stdout or "").strip()[-300:]
    bcc = 0
    for path_text in disassembly:
        try:
            bcc += bcc_functions(Path(path_text).read_text("utf-8", "replace"))
        except OSError:
            continue
    return {"status": status, "sources": sources, "disassembly": disassembly, "note": note, "exit_code": done.returncode,
            "runtime": str(runtime) if runtime is not None and Path(runtime).is_file() else "", "bcc_functions": bcc}


_BCC = re.compile(r"__pyarmor_bcc_\d+__")


def bcc_functions(asm: str) -> int:
    """Functions in BCC mode (body compiled to native code by PyArmor): their behaviour is not in the disassembly."""
    return len(set(_BCC.findall(asm)))


def merged_source(path: Path) -> bytes:
    """One readable file per 1shot result, the ``.das`` disassembly being authoritative and ``.cdc.py`` best effort.

    ``path``: the ``.1shot.das`` or the ``.1shot.cdc.py``. Written: pycdc's source (when there is one), the statements
    rebuilt from the disassembly by ``engine.lang.pydas``, and the string constants of every code object (BCC-mode
    function bodies are native code, but their constants stay in the disassembly). BCC functions are listed as
    unresolved: nothing is inferred about them."""
    name = path.name
    stem = name[:-len(".das")] if name.endswith(".das") else name[:-len(".cdc.py")] if name.endswith(".cdc.py") else name
    das, cdc = path.with_name(stem + ".das"), path.with_name(stem + ".cdc.py")
    try:
        asm = das.read_text("utf-8", "replace") if das.is_file() else ""
        text = cdc.read_text("utf-8", "replace") if cdc.is_file() else ""
    except OSError:
        return b""
    if not asm:
        return text.encode("utf-8")[:MAX_MERGED]
    from engine.lang import pydas

    parts = []
    if text.strip():
        parts += ["# ===== 1shot pycdc output (best effort{0}) =====".format(
            ", partial" if any(marker in text for marker in PARTIAL) else ""), text.rstrip(), ""]
    bcc = bcc_functions(asm)
    if bcc:
        parts.append("# LIMITATION: {0} function(s) in PyArmor BCC mode (native code); their behaviour is not resolved "
                     "statically".format(bcc))
    rebuilt = pydas.reconstruct(asm)
    if rebuilt:
        parts += ["# ===== statements rebuilt from the 1shot disassembly (authoritative) =====", rebuilt]
    strings = pydas.constants(asm)
    if strings:
        parts.append("# ===== string constants of all code objects (from the disassembly) =====")
        parts.append("_constants = [")
        parts.extend("    {0!r},".format(value) for value in strings)
        parts.append("]")
    return "\n".join(parts).encode("utf-8")[:MAX_MERGED]


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    """A PE carrying PyArmor: inside PyInstaller the PyInstaller step unpacks it; otherwise only report it."""
    if not armored(data):
        return None
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-8192:] or b"MEI\x0c\x0b\x0a\x0b\x0e" in data:
        return None     # pyinstaller.py extracts first, then calls unpack_folder on the extraction
    result = LangResult("pyarmor")
    result.facts = {"armored": True, "inside": "PE without a PyInstaller archive"}
    result.lines.append("PyArmor markers in a PE that is not a PyInstaller archive (Nuitka/cx_Freeze/custom loader?)")
    result.next_step = ("extract the bundled scripts and pyarmor_runtime first (they are not in a PyInstaller archive), "
                        "then run the PyArmor unpacker on that folder")
    return result


def unpack_script(script: Path, case: Path, extra_files: Optional[List[Path]] = None) -> Dict[str, Any]:
    """A loose armored ``.py`` (non-PE route): copy it (and any runtime files given) to a work folder and unpack."""
    work = case / "lang" / "pyarmor" / "in"
    work.mkdir(parents=True, exist_ok=True)
    try:
        header = armor_header(script.read_bytes()[:MAX_MERGED])
    except OSError:
        header = ""
    if header == "PYARMOR":
        return {"status": "unsupported: Pyarmor 7 or older (PYARMOR header)", "sources": [], "disassembly": [],
                "note": "limitation: 1shot supports Pyarmor 8.0 - 9.2.x only", "header": header}
    shutil.copyfile(script, work / (script.stem + ".py"))
    runtime = None
    for item in extra_files or ():
        if item.is_file():
            if re.match(r"pyarmor_runtime\.(pyd|so|dylib)$", item.name, re.I):
                folder = work / (item.parent.name if item.parent.name.lower().startswith("pyarmor_runtime") else "pyarmor_runtime_000000")
                folder.mkdir(parents=True, exist_ok=True)
                runtime = folder / item.name
                shutil.copyfile(item, runtime)
            else:
                shutil.copyfile(item, work / item.name)
    done = unpack_folder(work, case / "lang" / "pyarmor" / "out", runtime=runtime)
    done["header"] = header
    return done
