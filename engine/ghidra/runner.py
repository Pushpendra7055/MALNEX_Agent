"""Runs export_overview.py with pyghidra (``tools.ghidra_python``) as a subprocess."""

from __future__ import annotations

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
    completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout_seconds + 300,
                               env=toolpaths.ghidra_env(config))
    (case_dir / "logs").mkdir(exist_ok=True)
    (case_dir / "logs" / "ghidra_export.log").write_text(completed.stdout + "\n" + completed.stderr, encoding="utf-8")
    if completed.returncode != 0 or not raw.is_file():
        tail = (completed.stderr or completed.stdout).strip().splitlines()[-5:]
        raise RuntimeError("Ghidra export failed (exit {0}): {1}".format(completed.returncode, " | ".join(tail)))
    return raw


def cached(case_dir: Path) -> Optional[Path]:
    """The overview a finished case already has: the Ghidra export, or the .NET metadata overview."""
    for path in (case_dir / "ghidra_raw.json", case_dir / "dotnet" / DOTNET_RAW):
        if path.is_file():
            return path
    return None
