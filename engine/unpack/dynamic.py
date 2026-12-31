"""``mal_unpack`` dump path. THIS RUNS THE SAMPLE: ``run`` starts nothing unless ``gate.check(dynamic=True)`` passes.

Dumps are saved read-only under ``cases\\<sha256>\\dynamic\\`` and tagged ``[DYNAMIC]``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from engine.unpack import gate
from ida_ai_malware_analyst_plugin.analysis import layers as peeler

TAG = "[DYNAMIC]"
MAX_TIMEOUT_MS = 120_000
MAX_DUMPS = 32
MAX_DUMP_BYTES = 256 * 1024 * 1024


def _machine(data: bytes) -> Tuple[int, bool]:
    """(machine, is a DLL)."""
    header = peeler.pe_header(data)
    if header is None:
        raise ValueError("not a PE file")
    return int.from_bytes(data[header[0] + 4:header[0] + 6], "little"), bool(header[1] & 0x2000)


def exports(sample: Path) -> List[str]:
    """Named exports of a DLL (read from the file, nothing loaded)."""
    import pefile

    try:
        pe = pefile.PE(str(sample), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        table = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        return [item.name.decode("ascii", "replace") for item in (table.symbols if table else []) if item.name]
    except Exception:
        return []


def _rundll32(machine: int) -> Path:
    """The rundll32 of the DLL's bitness: System32 is 64-bit on x64 Windows, SysWOW64 the 32-bit one."""
    root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    host = root / ("SysWOW64" if machine == 0x14C and (root / "SysWOW64").is_dir() else "System32") / "rundll32.exe"
    if not host.is_file():
        raise ValueError("rundll32.exe not found at {0}".format(host))
    return host


def command(config: Dict[str, Any], sample: Path, target: Path, out_dir: Path, export: str = "",
            timeout_ms: int = 0, until_timeout: bool = False) -> List[str]:
    """Argument list (nothing is started). ``target``: the copy inside the work folder (.exe, or .dll for a DLL, which
    runs in rundll32 with ``export``: the analyst's choice, else its first named export, else ordinal #1; DllMain runs
    on load either way)."""
    settings = config.get("dynamic", {})
    machine, dll = _machine(Path(sample).read_bytes())
    key = {0x14C: "mal_unpack32", 0x8664: "mal_unpack64"}.get(machine)
    if key is None:
        raise ValueError("unsupported machine 0x{0:X}".format(machine))
    tool = Path(str(settings.get(key, "")))
    if tool.name.lower() != "mal_unpack.exe":
        raise ValueError("dynamic.{0} must point at mal_unpack.exe".format(key))
    # the run's own limit (unpack_tool.py dynamic --timeout-ms): the sample runs only this long, then it is dumped and killed
    timeout = max(1000, min(int(timeout_ms or settings.get("timeout_ms", 20000)), MAX_TIMEOUT_MS))
    # mal_unpack stops at the first suspicious sign (trigger A): a multi-stage loader is then dumped at its first stage.
    # until_timeout (trigger T): it runs the whole timeout, then dumps what was unpacked by then
    trigger = ["/trigger", "T"] if until_timeout else []
    if not dll:
        return [str(tool), "/exe", str(target), "/timeout", str(timeout)] + trigger + ["/dir", str(out_dir)]
    export = (export or "").strip() or next(iter(exports(sample)), "") or "#1"
    if not re.fullmatch(r"#?\w[\w@?$.]{0,127}", export):
        raise ValueError("export names are letters, digits and _ @ ? $ . (or #ordinal)")
    return [str(tool), "/exe", str(_rundll32(machine)), "/cmd", '"{0}",{1}'.format(target, export), "/img", str(target),
            "/timeout", str(timeout)] + trigger + ["/dir", str(out_dir)]


def collect(out_dir: Path) -> Dict[str, Any]:
    """Dumped images and report JSON found below ``out_dir``. Reads files only."""
    dumps: List[Dict[str, Any]] = []
    reports: Dict[str, Any] = {}
    seen = set()
    notes: List[str] = []
    for path in sorted(Path(out_dir).rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix.lower() == ".json":
            try:
                reports[path.name] = json.loads(path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                notes.append("unreadable report " + path.name)
            continue
        if path.stat().st_size > MAX_DUMP_BYTES:
            notes.append("dump too large, skipped: " + path.name)
            continue
        data = path.read_bytes()
        kind, detail = peeler.classify(data)
        digest = hashlib.sha256(data).hexdigest()
        if kind not in ("pe", "shellcode") or digest in seen:
            continue
        if len(dumps) >= MAX_DUMPS:
            notes.append("more than {0} dumps: rest ignored".format(MAX_DUMPS))
            break
        seen.add(digest)
        dumps.append({"tag": TAG, "path": str(path), "sha256": digest, "size": len(data), "kind": kind, "detail": detail})
    return {"tag": TAG, "dumps": dumps, "reports": reports, "notes": notes}


def run(config: Dict[str, Any], case: Path, confirm_sha256: str, snapshot_confirmed: bool = False,
        export: str = "", timeout_ms: int = 0, until_timeout: bool = False) -> Dict[str, Any]:
    """Runs the sample under mal_unpack on an isolated VM. Raises ``gate.GateRefused`` anywhere else."""
    case = Path(case)
    sample = case / "sample.bin"
    passed = gate.check(config, sample, confirm_sha256, dynamic=True, snapshot_confirmed=snapshot_confirmed).require()
    work = Path(tempfile.mkdtemp(prefix="malnex_dynamic_"))
    try:
        dll = _machine(sample.read_bytes())[1]
        target, out = work / ("sample.dll" if dll else "sample.exe"), work / "out"
        argv = command(config, sample, target, out, export, timeout_ms, until_timeout)
        shutil.copyfile(sample, target)
        out.mkdir()
        limit = int(argv[argv.index("/timeout") + 1]) / 1000.0 + 60
        try:
            done = subprocess.run(argv, cwd=str(work), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  errors="replace", timeout=limit)
            status, log = "exit {0}".format(done.returncode), (done.stdout + "\n" + done.stderr)[-8000:]
        except subprocess.TimeoutExpired:
            status, log = "tool timed out: revert the VM snapshot now", ""
        result = collect(out)
        folder = case / "dynamic"
        folder.mkdir(exist_ok=True)
        for number, item in enumerate(result["dumps"]):
            saved = folder / "dump_{0}_{1}_{2}.bin".format(number, item["kind"], item["sha256"][:12])
            if not saved.is_file():
                shutil.copyfile(item["path"], saved)
                saved.chmod(stat.S_IREAD)
            item["path"] = str(saved)
        result.update({"status": status, "log": log, "next": "revert the VM snapshot", "tag": passed.tag,
                       "host": "rundll32 " + argv[argv.index("/cmd") + 1].split(",", 1)[1] if "/cmd" in argv else "exe"})
        if passed.warnings:   # the analyst ran it with the network up: the sample may have reached the network
            result["network_up"] = list(passed.warnings)
            result["next"] = "revert the VM snapshot now; the sample ran with the network up and may have contacted its servers"
            for item in result["dumps"]:
                item["tag"] = passed.tag
        (folder / "dynamic.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)