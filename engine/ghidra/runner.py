"""Runs export_overview.py with pyghidra (``tools.ghidra_python``) as a subprocess."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional

from engine import toolpaths

DOTNET_RAW = "dotnet_raw.json"   # overview built from .NET metadata (engine.dotnet.overview), same format
EXPORT_SCRIPT = Path(__file__).resolve().parent / "export_overview.py"


def export(config: Dict[str, Any], sample: Path, case_dir: Path, timeout_seconds: int = 1800) -> Path:
    tools = config["tools"]
    raw = case_dir / "ghidra_raw.json"
    if raw.is_file():
        return raw
    missing = toolpaths.ghidra_missing(config)
    if missing:
        raise RuntimeError(missing)
    command = [
        tools["ghidra_python"], "-I", str(EXPORT_SCRIPT),
        "--sample", str(sample), "--project-dir", str(case_dir / "ghidra"), "--out", str(raw),
        "--ghidra-install-dir", tools["ghidra_install_dir"], "--timeout-seconds", str(timeout_seconds),
    ]
    workers = int(os.environ.get("MALNEX_BATCH_WORKERS") or 1)
    heap = toolpaths.ghidra_heap_mb(config, workers)
    if heap:
        command += ["--max-heap-mb", str(heap)]
    completed = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout_seconds + 300,
                               env=toolpaths.ghidra_env(config))
    (case_dir / "logs").mkdir(exist_ok=True)
    (case_dir / "logs" / "ghidra_export.log").write_text(completed.stdout + "\n" + completed.stderr, encoding="utf-8")
    if completed.returncode != 0 or not raw.is_file():
        raise RuntimeError("Ghidra export failed (exit {0}{1}): {2}".format(
            completed.returncode, ", heap {0} MiB".format(heap) if heap else "",
            failure_reason(completed.stdout, completed.stderr)))
    return raw


# JDK notices printed on every start; they are never the reason an export failed
_NOISE = re.compile(r"^(WARNING: |#\s*$|# (An error report|C:\\|/))")


def failure_reason(stdout: str, stderr: str) -> str:
    """The lines that say why: out-of-memory and our own message first, then the last non-notice lines."""
    lines = [line.strip() for line in (stderr + "\n" + stdout).splitlines() if line.strip()]
    useful = [line for line in lines if not _NOISE.match(line)]
    for marker in ("MALNEX:", "OutOfMemoryError", "insufficient memory"):
        hit = [line for line in useful if marker in line]
        if hit:
            return " | ".join(dict.fromkeys(hit[-2:] + useful[-2:]))
    return " | ".join(useful[-5:]) or "no output (the process ended before it wrote a reason)"


def cached(case_dir: Path) -> Optional[Path]:
    """The overview a finished case already has: the Ghidra export, or the .NET metadata overview."""
    for path in (case_dir / "ghidra_raw.json", case_dir / "dotnet" / DOTNET_RAW):
        if path.is_file():
            return path
    return None
