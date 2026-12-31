"""Optional emulation (phase 6). Both entry points call ``gate.check`` first and refuse when it fails.

``function``  one decryptor function of the sample in Unicorn: the image is mapped, no API exists (a call out
              of the image stops the run), instruction and time limits apply;
``module``    the whole module in Speakeasy (Windows APIs are simulated), in a child process that is killed on timeout
              and checks the gate again.

Results are tagged ``[EMULATED]``. A missing package is reported as ``unavailable``; nothing is installed.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import inspect
import json
import stat
import subprocess
import sys
import warnings
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from engine.unpack import gate  # noqa: E402

TAG = "[EMULATED]"
PAGE = 0x1000
MAX_INSTRUCTIONS = 50_000_000
MAX_READ = 16 * 1024 * 1024
MAX_IMAGE = 256 * 1024 * 1024
FUNCTION_SECONDS = 60
MODULE_SECONDS = 300


def available() -> Dict[str, bool]:
    return {name: importlib.util.find_spec(name) is not None for name in ("unicorn", "speakeasy")}


def _limit(config: Dict[str, Any]) -> int:
    return max(1, min(int(config.get("emulation", {}).get("max_instructions", 5_000_000)), MAX_INSTRUCTIONS))


def _run_unicorn(regions: Sequence[Tuple[int, bytes]], start: int, bits: int, args: Sequence[int],
                 reads: Sequence[Tuple[int, int]], limit: int) -> Dict[str, Any]:
    """Bounded run over in-memory regions. Private: callers must have passed the gate (tests use own bytes only)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        import unicorn
        from unicorn import x86_const as x86

    wide = bits == 64
    engine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if wide else unicorn.UC_MODE_32)
    pages = set()
    for base, data in regions:
        for page in range(base & ~(PAGE - 1), base + len(data), PAGE):
            pages.add(page)
    for page in sorted(pages):
        engine.mem_map(page, PAGE)
    for base, data in regions:
        engine.mem_write(base, data)

    def free(size: int, wanted: int) -> int:
        while any(page in pages for page in range(wanted, wanted + size, PAGE)):
            wanted += size
        engine.mem_map(wanted, size)
        pages.update(range(wanted, wanted + size, PAGE))
        return wanted

    stack = free(0x100000, 0x7F000000 if wide else 0x0F000000)
    stop = free(PAGE, 0x6F000000 if wide else 0x0E000000)
    pointer, width = stack + 0x80000, 8 if wide else 4
    frame = stop.to_bytes(width, "little")
    if wide:
        for register, value in zip((x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9), args):
            engine.reg_write(register, value & (2 ** 64 - 1))
        frame += b"\0" * 32 + b"".join((item & (2 ** 64 - 1)).to_bytes(8, "little") for item in args[4:])
        pointer -= 8   # entry RSP is 8 modulo 16, as after a call
    else:
        frame += b"".join((item & 0xFFFFFFFF).to_bytes(4, "little") for item in args)
    engine.mem_write(pointer, frame)
    engine.reg_write(x86.UC_X86_REG_RSP if wide else x86.UC_X86_REG_ESP, pointer)
    count = [0]

    def tick(_uc, _address, _size, _data):
        count[0] += 1

    def refuse(uc, *_rest):
        uc.emu_stop()
        outcome.append("stopped at a system call / interrupt")

    outcome: List[str] = []
    engine.hook_add(unicorn.UC_HOOK_CODE, tick)
    engine.hook_add(unicorn.UC_HOOK_INTR, refuse)
    engine.hook_add(unicorn.UC_HOOK_INSN, refuse, None, 1, 0, x86.UC_X86_INS_SYSCALL)
    try:
        engine.emu_start(start, stop, timeout=FUNCTION_SECONDS * 1_000_000, count=limit)
    except unicorn.UcError as exc:
        outcome.append("stopped: {0} (outside the mapped image, e.g. an API call)".format(exc))
    where = engine.reg_read(x86.UC_X86_REG_RIP if wide else x86.UC_X86_REG_EIP)
    returned = where == stop
    if not returned and not outcome:
        outcome.append("limit reached")
    output = []
    for address, size in reads:
        if not 0 < size <= MAX_READ:
            raise ValueError("read size must be 1..{0}".format(MAX_READ))
        try:
            output.append({"address": address, "data": bytes(engine.mem_read(address, size))})
        except unicorn.UcError:
            output.append({"address": address, "data": b"", "error": "not mapped"})
    return {"tag": TAG, "status": "returned" if returned else outcome[0], "returned": returned, "instructions": count[0],
            "stopped_at": where, "result": engine.reg_read(x86.UC_X86_REG_RAX if wide else x86.UC_X86_REG_EAX), "reads": output}


def _save(case: Path, stem: str, data: bytes) -> str:
    folder = case / "emulated"
    folder.mkdir(exist_ok=True)
    path = folder / "{0}_{1}.bin".format(stem, hashlib.sha256(data).hexdigest()[:12])
    if not path.is_file():
        path.write_bytes(data)
        path.chmod(stat.S_IREAD)
    return path.name


def _record(case: Path, name: str, value: Dict[str, Any]) -> None:
    folder = case / "emulated"
    folder.mkdir(exist_ok=True)
    (folder / name).write_text(json.dumps(value, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def function(config: Dict[str, Any], case: Path, confirm_sha256: str, address: int, args: Sequence[int] = (),
             reads: Sequence[Tuple[int, int]] = ()) -> Dict[str, Any]:
    """Emulate one function (virtual address) and read back ``reads`` = (address, size) buffers."""
    case = Path(case)
    sample = case / "sample.bin"
    gate.check(config, sample, confirm_sha256).require()
    if not available()["unicorn"]:
        return {"tag": TAG, "status": "unavailable: the unicorn package is not installed", "reads": []}
    import pefile

    pe = pefile.PE(str(sample), fast_load=True)
    if pe.OPTIONAL_HEADER.SizeOfImage > MAX_IMAGE:
        raise ValueError("image too large")
    base = pe.OPTIONAL_HEADER.ImageBase
    image = pe.get_memory_mapped_image()
    image = image.ljust(pe.OPTIONAL_HEADER.SizeOfImage, b"\0")
    bits = 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32
    result = _run_unicorn([(base, image)], address, bits, args, reads, _limit(config))
    for number, item in enumerate(result["reads"]):
        data = item.pop("data")
        item.update({"size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                     "file": _save(case, "function_{0:X}_{1}".format(address, number), data) if data else ""})
    _record(case, "function_{0:X}.json".format(address), result)
    return result


def parse_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Speakeasy report -> API calls, strings, network and file indicators, all bounded and tagged."""
    calls: List[Dict[str, Any]] = []
    network, files, errors = [], [], []
    registry: List[Dict[str, Any]] = []
    processes: List[Dict[str, Any]] = []
    for run in report.get("runs") or []:   # speakeasy 2.x: one event list per run (entry point, TLS, export, child)
        if not isinstance(run, dict):
            continue
        for event in run.get("events") or []:
            kind = str(event.get("event") or "")
            if kind == "api" and len(calls) < 5000:
                calls.append({"pc": (event.get("pos") or {}).get("pc"), "api": event.get("api_name"),
                              "args": [str(a.get("display", a.get("value")) if isinstance(a, dict) else a)[:200] for a in event.get("args") or []],
                              "ret": event.get("return_value"), "run": run.get("type")})
            elif kind.startswith("net_"):
                network.append({key: str(value)[:300] for key, value in event.items() if key != "pos"})
            elif kind.startswith(("file_", "directory_")):
                files.append({"event": kind, "path": str(event.get("path") or event.get("name") or "")[:300]})
            elif kind.startswith("reg_"):
                registry.append({key: str(value)[:300] for key, value in event.items() if key != "pos"})
            elif kind in ("process_create", "thread_inject"):
                processes.append({key: str(value)[:300] for key, value in event.items() if key != "pos"})
        if run.get("error"):
            errors.append(str(run["error"])[:500])
    for entry in report.get("entry_points") or []:   # speakeasy 1.x
        if not isinstance(entry, dict):
            continue
        for api in entry.get("apis") or []:
            if len(calls) < 5000:
                calls.append({"pc": api.get("pc"), "api": api.get("api_name"), "args": [str(a)[:200] for a in api.get("args") or []],
                              "ret": api.get("ret_val")})
        events = entry.get("network_events") or {}
        for item in (events.get("dns") or []) + (events.get("traffic") or []) if isinstance(events, dict) else []:
            network.append({key: str(value)[:300] for key, value in item.items()})
        for item in entry.get("file_access") or []:
            files.append({key: str(item.get(key))[:300] for key in ("event", "path") if key in item})
        if entry.get("error"):
            errors.append(str(entry["error"])[:500])
    strings = report.get("strings") or {}
    memory = strings.get("in_memory") or {} if isinstance(strings, dict) else {}
    found = [str(item)[:300] for key in ("ansi", "unicode") for item in memory.get(key) or []]
    return {"tag": TAG, "api_calls": calls, "network": network[:500], "files": files[:500], "errors": errors[:50],
            "registry": registry[:500], "processes": processes[:200], "strings_in_memory": found[:2000]}


def module_command(case: Path, confirm_sha256: str, out: Path) -> List[str]:
    return [sys.executable, "-I", str(Path(__file__).resolve()), "--case", str(case), "--confirm", confirm_sha256, "--out", str(out)]


def module(config: Dict[str, Any], case: Path, confirm_sha256: str) -> Dict[str, Any]:
    """Emulate the whole module with Speakeasy in a bounded child process."""
    case = Path(case)
    passed = gate.check(config, case / "sample.bin", confirm_sha256).require()
    if not available()["speakeasy"]:
        return {"tag": TAG, "status": "unavailable: the speakeasy package is not installed"}
    folder = case / "emulated"
    folder.mkdir(exist_ok=True)
    out = folder / "speakeasy_report.json"
    if out.is_file():
        out.unlink()
    try:
        done = subprocess.run(module_command(case, confirm_sha256, out), stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, errors="replace", timeout=MODULE_SECONDS)
        status = "ok" if done.returncode == 0 else "exit {0}: {1}".format(done.returncode, done.stderr.strip()[-400:])
    except subprocess.TimeoutExpired:
        status = "timed out after {0} s".format(MODULE_SECONDS)
    result = parse_report(json.loads(out.read_text(encoding="utf-8"))) if out.is_file() else {"tag": TAG}
    result["status"] = status
    if passed.warnings:   # Speakeasy fakes network calls, but the analyst waived the isolation check: say so
        result["tag"], result["network_up"] = passed.tag, list(passed.warnings)
    _record(case, "module.json", result)
    return result


def _worker() -> int:
    parser = argparse.ArgumentParser()
    for name in ("--case", "--confirm", "--out"):
        parser.add_argument(name, required=True)
    options = parser.parse_args()
    from engine.config import load_config

    config, sample = load_config(), Path(options.case) / "sample.bin"
    gate.check(config, sample, options.confirm).require()
    from speakeasy import Speakeasy

    two = "auto_mount" in inspect.signature(Speakeasy.__init__).parameters
    # 2.x: no host folder is mounted into the emulated file system (loading from bytes mounts none either)
    emulator = Speakeasy(auto_mount=False) if two else Speakeasy()
    count, limit = [0], _limit(config)

    def tick(emu, _address, _size, *_ctx):   # 1.x passes a context, 2.x does not
        count[0] += 1
        if count[0] >= limit:
            emu.stop()

    loaded = emulator.load_module(data=sample.read_bytes())
    emulator.add_code_hook(tick)
    if "all_entrypoints" in inspect.signature(emulator.run_module).parameters:
        emulator.run_module(loaded, all_entrypoints=True)
    else:   # 2.x runs the entry point, TLS callbacks and exports (runs.exports, on by default)
        emulator.run_module(loaded)
    report = emulator.get_report()
    if hasattr(report, "model_dump"):   # 2.x: a Pydantic model
        report = report.model_dump(mode="json")
    Path(options.out).write_text(json.dumps(report, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(_worker())