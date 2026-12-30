"""de4dot step: a cleaned copy of an obfuscated .NET assembly (ConfuserEx, .NET Reactor, Eazfuscator, ...).

Static only. setup.bat never unpacks de4dot's AssemblyServer helpers, and the string decrypter type is always
``emulate`` (de4dot's own IL emulator) or ``none``: the sample's code is never loaded for execution. The cleaned
copy is sample content: data for the analyst, the decompiler and the AI, never instructions.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any, Dict

from engine import ROOT
from engine.toolpaths import NO_WINDOW, SETUP_HINT

STRING_MODES = ("emulate", "none")
#: obfuscator names from dotnet_assess -> de4dot(-cex) deobfuscator type, forced when de4dot's own detection fails
FORCE_TYPES = (("confuser", "crx"), (".net reactor", "dr4"), ("eazfuscator", "ef"), ("smartassembly", "sa"),
               ("babel", "bl"), ("agile", "an"), ("clisecure", "an"), ("dotfuscator", "df"), ("crypto obfuscator", "co"),
               ("deepsea", "ds"), ("goliath", "go"), ("maxtocode", "mc"), ("skater", "sn"), ("ilprotector", "il"),
               ("codeveil", "cv"), ("codewall", "cw"), ("rummage", "rm"), ("spices", "sn"))
_DETECTED = re.compile(r"Detected\s+(.+?)\s*\(", re.I)


def tool(config: Dict[str, Any]) -> str:
    path = str(config.get("tools", {}).get("de4dot", "") or "")
    if not path:
        return ""
    folder = Path(path).parent
    if any(folder.rglob("AssemblyServer*")):     # those helpers run the sample's code: refuse the whole tool
        return ""
    return path if Path(path).is_file() else ""


def forced_type(obfuscation: Any) -> str:
    text = " ".join(str(item) for item in obfuscation or ()).lower()
    return next((code for name, code in FORCE_TYPES if name in text), "")


def _first_error(text: str) -> str:
    for line in text.splitlines():
        if "Exception" in line or "error" in line.lower():
            return line.strip()[:240]
    return text.strip()[-240:]


def run(config: Dict[str, Any], assembly: Path, out_dir: Path, timeout_seconds: int = 120,
        obfuscation: Any = ()) -> Dict[str, Any]:
    """de4dot with its own detection; when that names no obfuscator or fails and the engine named one, again with
    that deobfuscator forced (``-p``)."""
    first = _run_once(config, assembly, out_dir, timeout_seconds, "")
    code = forced_type(obfuscation)
    unknown = not first.get("detected") or "unknown" in str(first.get("detected")).lower()
    if code and (first["status"] not in ("ok", "cached") or unknown):
        second = _run_once(config, assembly, out_dir, timeout_seconds, code)
        second["first_try"] = {key: first.get(key) for key in ("status", "detected", "error")}
        if second["status"] == "ok" or first["status"] != "ok":
            return second
    return first


def _run_once(config: Dict[str, Any], assembly: Path, out_dir: Path, timeout_seconds: int, force: str) -> Dict[str, Any]:
    """``{"status", "file", "detected", "mode", "note"}``; ``file`` is the cleaned assembly when de4dot changed it."""
    exe = tool(config)
    if not exe:
        return {"status": "unavailable", "note": "de4dot not found (or its AssemblyServer helpers are present): " + SETUP_HINT}
    settings = config.get("dotnet", {}) if isinstance(config.get("dotnet", {}), dict) else {}
    mode = str(settings.get("de4dot_strings", "emulate"))
    if mode not in STRING_MODES:
        mode = "emulate"
    out = out_dir / "deobfuscated.bin"
    if out.is_file() and out.stat().st_size and not force:
        return {"status": "cached", "file": str(out), "mode": mode, "detected": "(cached)"}
    if force:
        out.unlink(missing_ok=True)
    command = [exe, "-f", str(assembly), "-o", str(out), "--strtyp", mode] + (["-p", force] if force else [])
    try:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout_seconds, cwd=str(out_dir), creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        out.unlink(missing_ok=True)
        return {"status": "timeout", "mode": mode, "note": "de4dot did not finish in {0}s".format(timeout_seconds)}
    except OSError as exc:
        return {"status": "error", "mode": mode, "note": "de4dot could not start: {0}".format(exc)}
    text = (done.stdout or "") + "\n" + (done.stderr or "")
    detected = _DETECTED.search(text)
    result = {"status": "ok" if done.returncode == 0 and out.is_file() else "error", "mode": mode,
              "detected": detected.group(1).strip() if detected else "",
              "file": str(out) if out.is_file() else "", "exit_code": done.returncode, "forced": force}
    if result["status"] != "ok" and "AssemblyServer" in text:
        # de4dot wanted its AssemblyServer helper (it runs the sample's code); malnex never installs it, by design
        result.update(status="skipped", note="de4dot asked for its AssemblyServer helper, which runs the sample's code "
                      "and is never installed (static only); the original assembly was decompiled instead")
        return result
    if result["status"] != "ok":
        result["error"] = _first_error(text)
        result["note"] = text.strip()[-300:]
    return result
