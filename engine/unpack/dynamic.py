"""``mal_unpack`` dump path. THIS RUNS THE SAMPLE: ``run`` starts nothing unless ``gate.check(dynamic=True)`` passes.

Dumps are saved read-only under ``cases\\<sha256>\\dynamic\\`` and tagged ``[DYNAMIC]``.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from engine.unpack import gate
from ida_ai_malware_analyst_plugin.analysis import layers as peeler

TAG = "[DYNAMIC]"
MAX_TIMEOUT_MS = 120_000
MAX_DUMPS = 32
MAX_DUMP_BYTES = 256 * 1024 * 1024


def _machine(data: bytes) -> int:
    header = peeler.pe_header(data)
    if header is None:
        raise ValueError("not a PE file")
    if header[1] & 0x2000:
        raise ValueError("DLL: mal_unpack needs an EXE host process, not supported here")
    return int.from_bytes(data[header[0] + 4:header[0] + 6], "little")


def command(config: Dict[str, Any], sample: Path, target: Path, out_dir: Path) -> List[str]:
    """Argument list (nothing is started). ``target``: the .exe copy inside the work folder."""
    settings = config.get("dynamic", {})
    machine = _machine(Path(sample).read_bytes())
    key = {0x14C: "mal_unpack32", 0x8664: "mal_unpack64"}.get(machine)
    if key is None:
        raise ValueError("unsupported machine 0x{0:X}".format(machine))
    tool = Path(str(settings.get(key, "")))
    if tool.name.lower() != "mal_unpack.exe":
        raise ValueError("dynamic.{0} must point at mal_unpack.exe".format(key))
    timeout = max(1000, min(int(settings.get("timeout_ms", 20000)), MAX_TIMEOUT_MS))
    return [str(tool), "/exe", str(target), "/timeout", str(timeout), "/dir", str(out_dir)]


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


def run(config: Dict[str, Any], case: Path, confirm_sha256: str, snapshot_confirmed: bool = False) -> Dict[str, Any]:
    """Runs the sample under mal_unpack on an isolated VM. Raises ``gate.GateRefused`` anywhere else."""
    case = Path(case)
    sample = case / "sample.bin"
    passed = gate.check(config, sample, confirm_sha256, dynamic=True, snapshot_confirmed=snapshot_confirmed).require()
    work = Path(tempfile.mkdtemp(prefix="malnex_dynamic_"))
    try:
        target, out = work / "sample.exe", work / "out"
        argv = command(config, sample, target, out)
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
        result.update({"status": status, "log": log, "next": "revert the VM snapshot", "tag": passed.tag})
        if passed.warnings:   # the analyst ran it with the network up: the sample may have reached the network
            result["network_up"] = list(passed.warnings)
            result["next"] = "revert the VM snapshot now; the sample ran with the network up and may have contacted its servers"
            for item in result["dumps"]:
                item["tag"] = passed.tag
        (folder / "dynamic.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)