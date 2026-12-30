"""Is malnex ready on this PC?   malnex doctor [--self-test] [--json]

Starts only the tools themselves (YARA, 7-Zip, .NET, Java) on harmless input. ``--self-test`` triages one clean Windows
file end to end in a temporary folder. Exit code 0: ready (warnings allowed), 1: something required is missing.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from engine import __version__, toolpaths  # noqa: E402
from engine.config import read_raw  # noqa: E402

OK, WARN, FAIL, INFO = "ok", "warning", "MISSING", "info"
PACKAGES = ("pefile", "capstone", "olefile", "oletools", "msoffcrypto", "Crypto", "flirt", "pyghidra", "jpype")


class Doctor:
    def __init__(self) -> None:
        self.rows: List[Dict[str, str]] = []

    def add(self, state: str, name: str, text: str) -> None:
        self.rows.append({"state": state, "name": name, "text": text})

    def run(self, name: str, command: List[str], good: Any, state: str = FAIL, **options: Any) -> str:
        """Start a tool; ``good(result)`` gives the text to show, or "" for a failure."""
        try:
            done = toolpaths.run_quiet(command, **options)
            text = good(done)
        except (OSError, subprocess.SubprocessError) as exc:
            self.add(state, name, "does not start: {0}".format(str(exc)[:160]))
            return ""
        self.add(OK if text else state, name, text or "failed: " + (done.stderr or done.stdout).strip()[-200:])
        return text


def check(doctor: Doctor) -> Dict[str, Any]:
    from engine.signatures import yara_scan

    raw = read_raw()
    config = toolpaths.resolve(raw)
    tools, written = config["tools"], raw.get("tools") or {}
    good = toolpaths.python_ok()
    doctor.add(OK if good else FAIL, "Python", "{0} ({1}){2}".format(
        sys.version.split()[0], sys.executable, "" if good else ": 64-bit 3.11 - 3.13 needed"))
    missing = [name for name in PACKAGES if importlib.util.find_spec(name) is None]
    if missing == ["pyghidra", "jpype"] and tools["ghidra_python"] and Path(tools["ghidra_python"]) != Path(sys.executable):
        missing = []                       # Ghidra has its own Python environment here
    doctor.add(FAIL if missing else OK, "packages", ("missing: " + ", ".join(missing)) if missing else "all present")
    for name in toolpaths.FINDERS:
        wanted = toolpaths.expand(written.get(name))
        if wanted and wanted != tools[name]:
            doctor.add(WARN, "settings", "tools.{0} is not usable on this PC: {1}{2}".format(
                name, wanted, "; using " + tools[name] if tools[name] else ""))

    with tempfile.TemporaryDirectory(prefix="malnex_doctor_") as work:
        probe = Path(work) / "probe.bin"
        probe.write_bytes(b"MZ" + b"\0" * 62)
        if tools["yara"]:
            doctor.run("YARA", [tools["yara"], "-v"], lambda done: "{0} ({1})".format(done.stdout.strip(), tools["yara"]) if not done.returncode else "")
            files = yara_scan.rule_files(config)
            family = [path for path in files if ROOT / "families" in path.parents]
            broken = []
            for path in files:
                try:
                    done = toolpaths.run_quiet([tools["yara"], "-w", str(path), str(probe)], timeout=180)
                    if done.returncode:
                        broken.append("{0} ({1})".format(path.name, (done.stderr or "").strip().rsplit(": ", 1)[-1][:80]))
                except (OSError, subprocess.SubprocessError) as exc:
                    broken.append("{0} ({1})".format(path.name, str(exc)[:80]))
            general = len(files) - len(family)
            names = {path.name.lower() for path in files}
            missing = [label for label, name in (("Malpedia", "malpedia_win.yar"), ("YARA-Forge", "yaraforge_core.yar"))
                       if name not in names]
            from ida_ai_malware_analyst_plugin.analysis.rule_pack import stale_note

            old = stale_note(files)
            doctor.add(WARN if broken or not general or missing or old else OK, "YARA rules",
                       "{0} rule files + {1} family packs{2}{3}{4}{5}".format(
                           general, len(family), "" if general else ": no general rules, run setup.bat again",
                           "; missing: {0} (run setup.bat again)".format(", ".join(missing)) if missing and general else "",
                           "; older than a week: run setup.bat again for the latest" if old else "",
                           "; do not compile: " + ", ".join(broken) if broken else ""))
        else:
            doctor.add(FAIL, "YARA", "not found: " + toolpaths.SETUP_HINT)
        if tools["seven_zip"]:
            doctor.run("7-Zip", [tools["seven_zip"], "i"], lambda done: tools["seven_zip"] if not done.returncode else "", WARN)
        else:
            doctor.add(WARN, "7-Zip", "not found: 7z, RAR, CAB and disk images stay closed")
        if tools.get("upx"):
            doctor.run("UPX", [tools["upx"], "--version"], lambda done: (done.stdout.splitlines() or [""])[0] + " (" + tools["upx"] + ")"
                       if not done.returncode else "", WARN)
        else:
            doctor.add(WARN, "UPX", "not found: UPX-packed files are not unpacked (run setup.bat)")
        from engine.dotnet import deobfuscate

        if deobfuscate.tool(config):
            doctor.add(OK, "de4dot", "{0} (static: no AssemblyServer, strings emulated)".format(tools["de4dot"]))
        else:
            doctor.add(WARN, "de4dot", "not found, or its AssemblyServer helpers are present: obfuscated .NET stays "
                       "obfuscated in the C# view; " + toolpaths.SETUP_HINT)
        doctor.add(OK if tools.get("pyinstxtractor") else WARN, "PyInstaller kit", "extractor {0}; decompiler pycdc {1}".format(
            "ok" if tools.get("pyinstxtractor") else "missing (" + toolpaths.SETUP_HINT + ")",
            "ok" if tools.get("pycdc") else "not set (optional: tools.pycdc in config\\pipeline.json)"))
        doctor.add(OK if tools.get("pyarmor_1shot") else WARN, "PyArmor", "static unpacker {0}".format(
            tools["pyarmor_1shot"] if tools.get("pyarmor_1shot") else "missing: " + toolpaths.SETUP_HINT))
        doctor.add(*_libid_check(config))
        if tools["dotnet"] and tools["ildecomp"]:
            env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
            out = Path(work) / "self.cs"
            doctor.run("C# view", [tools["dotnet"], tools["ildecomp"], tools["ildecomp"], str(out), "--max-seconds", "30"],
                       lambda done: "decompiler works ({0})".format(tools["dotnet"]) if not done.returncode and out.is_file() else "", WARN, env=env)
        else:
            doctor.add(WARN, "C# view", ".NET {0} runtime or bin\\ildecomp not found: verdicts still work, no C# source".format(toolpaths.DOTNET_MAJOR))
    if tools["java_home"]:
        doctor.run("Java", [str(Path(tools["java_home"]) / "bin" / "java.exe"), "-version"],
                   lambda done: "{0} ({1})".format((done.stderr or done.stdout).splitlines()[0], tools["java_home"]) if not done.returncode else "")
    problem = toolpaths.ghidra_missing(config)
    if problem:
        doctor.add(FAIL, "Ghidra", problem)
    else:
        doctor.run("Ghidra", [tools["ghidra_python"], "-I", "-c", "import pyghidra; print(pyghidra.__version__)"],
                   lambda done: "{0} ({1}), pyghidra {2}".format(toolpaths.ghidra_version(Path(tools["ghidra_install_dir"])),
                                                                tools["ghidra_install_dir"], done.stdout.strip()) if not done.returncode else "",
                   env=toolpaths.ghidra_env(config))
    database = ROOT / "familydb" / "features.sqlite"
    doctor.add(OK if database.is_file() else WARN, "fingerprints", str(database.name) if database.is_file() else "no database: starts empty")
    try:
        from engine.ai import agent_clis, session

        active = session.provider_name(config)
        for name, (label, _exe, how) in agent_clis.CLIS.items():
            state = agent_clis.status(name, session.cli_path(config, name))
            mark = " (ai.provider)" if name == active else ""
            doctor.add(OK if state["signed_in"] else WARN if name == active else INFO, "AI " + name,
                       label + mark + ": " + ("signed in - " + state["detail"] if state["signed_in"] else
                                              state["detail"] + ("; sign in: malnex ai login " + name if state["installed"] else "")))
    except Exception as exc:   # the AI is optional: never fail the doctor for it
        doctor.add(WARN, "AI CLIs", "status unavailable: {0}".format(str(exc)[:200]))
    enabled = [name for name in ("ai", "emulation", "dynamic") if (config.get(name) or {}).get("enabled") is True]
    risky = [name for name in enabled if name != "ai"]
    doctor.add(WARN if risky else OK, "safety", ("ON: " + ", ".join(enabled) + (" - only for an isolated VM" if risky else ""))
               if enabled else "AI, emulation and dynamic unpacking are off")
    return config


def _libid_check(config: Dict[str, Any]) -> tuple:
    """python-flirt loads and matches, and the FLIRT signature folders parse (library identification, libid.py)."""
    try:
        import flirt
    except ImportError:
        return FAIL, "FLIRT", "python-flirt is missing: " + toolpaths.SETUP_HINT
    dirs = toolpaths.flirt_sig_dirs(config)
    own = config["tools"].get("flirt_sigs")
    if not own:
        return WARN, "FLIRT", "python-flirt {0}; runtime\\sigs (capa signatures) missing: {1}".format(
            getattr(flirt, "__version__", "ok"), toolpaths.SETUP_HINT)
    try:
        sigs = sorted(Path(own).glob("*.sig"))
        smallest = min(sigs, key=lambda item: item.stat().st_size)
        flirt.compile(flirt.parse_sig(smallest.read_bytes())).match(b"\x90" * 64)
    except Exception as exc:
        return FAIL, "FLIRT", "signatures in {0} do not load: {1}".format(own, str(exc)[:160])
    extra = [item for item in dirs if Path(item).resolve() != Path(own).resolve()]
    return OK, "FLIRT", "{0} signature files in {1}{2}".format(
        len(sigs), own, "; also " + ", ".join(extra) if extra else "")


def self_test(doctor: Doctor) -> None:
    """hostname.exe (clean, small, native) through the whole pipeline; the case is deleted afterwards."""
    sample = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "hostname.exe"
    work = Path(tempfile.mkdtemp(prefix="malnex_selftest_"))
    script = ("import sys, json; from pathlib import Path; sys.path.insert(0, sys.argv[1]); from engine import pipeline as p; c = p.load_config(); "
              "c['ai'] = dict(c.get('ai') or {}, enabled=False); p.load_config = lambda: c; r = p.run(Path(sys.argv[2]), cases_dir=Path(sys.argv[3])); "
              "print(json.dumps([r['verdict'].get('final'), r['timings'].get('overview_source')]))")
    started = time.monotonic()
    try:
        done = toolpaths.run_quiet([sys.executable, "-I", "-c", script, str(ROOT), str(sample), str(work)], timeout=900)
        final, source = json.loads(done.stdout.strip().splitlines()[-1]) if done.returncode == 0 else ("", "")
        good = final == "CLEAN" and source == "ghidra"
        doctor.add(OK if good else FAIL, "self-test", "hostname.exe -> {0} in {1:.0f} s".format(final, time.monotonic() - started) if final
                   else "triage failed: " + (done.stderr or done.stdout).strip()[-400:])
    except (subprocess.SubprocessError, OSError, ValueError, IndexError) as exc:
        doctor.add(FAIL, "self-test", str(exc)[:300])
    finally:
        def writable(action: Any, name: str, _error: Any) -> None:
            os.chmod(name, stat.S_IWRITE)
            action(name)
        try:
            shutil.rmtree(work, onerror=writable)
        except OSError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(prog="malnex doctor", description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true", help="also triage a clean Windows file (about a minute)")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    doctor = Doctor()
    check(doctor)
    if options.self_test and not any(row["state"] == FAIL for row in doctor.rows):
        self_test(doctor)
    ready = not any(row["state"] == FAIL for row in doctor.rows)
    if options.json:
        print(json.dumps({"engine": __version__, "ready": ready, "checks": doctor.rows}, indent=2))
    else:
        for row in doctor.rows:
            print("{0:<8} {1:<13} {2}".format(row["state"], row["name"], row["text"]))
        print("\n" + ("MALNEX_Agent {0} is ready. Try: malnex triage <file>".format(__version__) if ready else "Not ready: " + toolpaths.SETUP_HINT))
    return 0 if ready else 1


if __name__ == "__main__":
    sys.exit(main())
