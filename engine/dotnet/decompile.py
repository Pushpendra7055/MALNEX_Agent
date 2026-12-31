"""ILSpy decompile step: runs malnex's own ``ildecomp`` (built on ILSpy's ICSharpCode.Decompiler.dll).

The decompiler reads the assembly as metadata; nothing from the sample is loaded or executed. The C# it
writes is sample content: data for the analyst and the AI, never instructions.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict

from engine import ROOT
from engine.toolpaths import DOTNET_MAJOR, SETUP_HINT

DEFAULT_TOOL = ROOT / "bin" / "ildecomp" / "ildecomp.dll"
BUILD_HINT = "needs bin\\ildecomp\\ildecomp.dll and the .NET {0} runtime: {1}".format(DOTNET_MAJOR, SETUP_HINT)


def tool_command(config: Dict[str, Any]) -> list:
    tools = config.get("tools", {})
    configured = str(tools.get("ildecomp", "") or "")
    path = Path(configured) if configured else DEFAULT_TOOL
    if not path.is_absolute():
        path = ROOT / path
    if not path.is_file():
        return []
    if path.suffix.lower() == ".exe":
        return [str(path)]
    dotnet = str(tools.get("dotnet", "") or "") or shutil.which("dotnet") or ""
    return [dotnet, str(path)] if dotnet else []


def run(config: Dict[str, Any], assembly: Path, out_cs: Path, timeout_seconds: int = 240) -> Dict[str, Any]:
    command = tool_command(config)
    if not command:
        return {"status": "unavailable", "note": "C# decompiler unavailable - " + BUILD_HINT}
    if out_cs.is_file() and out_cs.stat().st_size:
        index = out_cs.with_suffix(".json")
        summary = json.loads(index.read_text(encoding="utf-8")) if index.is_file() else {}
        summary.pop("types", None)
        summary.update({"status": "cached", "file": str(out_cs)})
        return summary
    out_cs.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
    full = command + [str(assembly), str(out_cs), "--max-seconds", str(int(timeout_seconds)),
                      "--index", str(out_cs.with_suffix(".json"))]
    try:
        completed = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                   timeout=timeout_seconds + 60, env=env, cwd=str(out_cs.parent))
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "note": "ildecomp did not finish in {0}s".format(timeout_seconds + 60)}
    except OSError as exc:
        return {"status": "error", "note": "ildecomp could not start: {0}".format(exc)}
    summary: Dict[str, Any] = {}
    for line in reversed(completed.stdout.strip().splitlines()):
        try:
            summary = json.loads(line)
            break
        except ValueError:
            continue
    status = {0: "ok", 4: "partial (time limit)", 3: "not a .NET assembly"}.get(completed.returncode, "error")
    summary.update({"status": status, "file": str(out_cs) if out_cs.is_file() else "",
                    "exit_code": completed.returncode})
    if completed.returncode not in (0, 4):
        summary["note"] = (completed.stderr or completed.stdout).strip()[-300:]
    return summary
