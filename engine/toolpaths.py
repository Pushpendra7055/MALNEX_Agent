"""Where the external tools are, on any PC. Standard library only (the setup imports this before packages exist).

Order for every tool: the path in the config (environment variables expanded, relative paths from the project
folder), then ``runtime\\`` (filled by ``setup.bat``), then what the PC already has (environment, PATH, usual folders).
A tool that is nowhere resolves to "" and the step that needs it says so.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "runtime"
VENV_PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"
SETUP_HINT = "run setup.bat in the malnex folder"
MIN_JAVA = 25                    # Ghidra 12.2; ``java_needed`` reads it from the Ghidra in use
DOTNET_MAJOR = 10
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def expand(value: Any) -> str:
    """Absolute form of a configured path: %VARS% expanded, relative paths from the project folder."""
    text = os.path.expandvars(str(value or "").strip())
    if not text:
        return ""
    path = Path(text)
    return str(path if path.is_absolute() else ROOT / path)


def _program_files(*parts: str) -> List[Path]:
    roots = [os.environ.get(name, "") for name in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")]
    return [Path(root, *parts) for root in dict.fromkeys(roots) if root]


def _on_path(*names: str) -> List[Path]:
    return [Path(found) for found in (shutil.which(name) for name in names) if found]


def is_tool(path: Path) -> bool:
    """An existing, non-empty file (a failed download can leave a 0-byte exe behind)."""
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def is_ghidra(path: Path) -> bool:
    return (path / "support" / "LaunchSupport.jar").is_file() and (path / "Ghidra" / "application.properties").is_file()


def ghidra_version(path: Path) -> str:
    try:
        text = (path / "Ghidra" / "application.properties").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    found = re.search(r"(?m)^application\.version=(\S+)", text)
    return found.group(1) if found else ""


def java_major(home: Path) -> int:
    """From the JDK's ``release`` file, so nothing is started. 0: not a JDK, or unknown."""
    if not ((home / "bin" / "java.exe").is_file() and (home / "bin" / "server" / "jvm.dll").is_file()):
        return 0
    try:
        found = re.search(r'JAVA_VERSION="(\d+)', (home / "release").read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return 0
    return int(found.group(1)) if found else 0


def java_needed(ghidra: str) -> int:
    """The lowest Java version this Ghidra accepts, from its own properties file."""
    try:
        text = (Path(ghidra) / "Ghidra" / "application.properties").read_text(encoding="utf-8", errors="replace") if ghidra else ""
    except OSError:
        text = ""
    found = re.search(r"(?m)^application\.java\.min=(\d+)", text)
    return int(found.group(1)) if found else MIN_JAVA


def is_java(home: Path, needed: int = MIN_JAVA) -> bool:
    return java_major(home) >= needed


def has_dotnet_runtime(exe: Path) -> bool:
    base = exe.resolve().parent / "shared" / "Microsoft.NETCore.App"
    try:
        return any(item.name.split(".", 1)[0] == str(DOTNET_MAJOR) for item in base.iterdir())
    except OSError:
        return False


def _ghidra() -> List[Path]:
    return [RUNTIME / "ghidra"] + [Path(os.environ[name]) for name in ("GHIDRA_INSTALL_DIR",) if os.environ.get(name)]


def _java() -> List[Path]:
    homes = [RUNTIME / "jdk"] + ([Path(os.environ["JAVA_HOME"])] if os.environ.get("JAVA_HOME") else [])
    for vendor in ("Eclipse Adoptium", "Java", "Microsoft", "Amazon Corretto", "Zulu"):
        for folder in _program_files(vendor):
            try:
                homes += sorted((item for item in folder.iterdir() if item.is_dir()), reverse=True)
            except OSError:
                continue
    return homes


def _is_dotnet(path: Path) -> bool:
    return is_tool(path) and has_dotnet_runtime(path)


def is_sig_dir(path: Path) -> bool:
    """A folder with at least one non-empty FLIRT ``.sig`` file."""
    try:
        return path.is_dir() and any(is_tool(item) for item in path.glob("*.sig"))
    except OSError:
        return False


#: tool -> (candidates, test)
FINDERS: Dict[str, tuple] = {
    "yara": (lambda: [RUNTIME / "yara" / "yara64.exe"] + _on_path("yara64", "yara"), is_tool),
    "upx": (lambda: [RUNTIME / "upx" / "upx.exe"] + _on_path("upx"), is_tool),
    "seven_zip": (lambda: [RUNTIME / "7zip" / "7z.exe"] + _program_files("7-Zip", "7z.exe") + _on_path("7z"), is_tool),
    "ghidra_install_dir": (_ghidra, is_ghidra),
    "ghidra_python": (lambda: [VENV_PYTHON], is_tool),
    "java_home": (_java, is_java),
    "dotnet": (lambda: [RUNTIME / "dotnet" / "dotnet.exe"] + _on_path("dotnet") + _program_files("dotnet", "dotnet.exe"), _is_dotnet),
    "ildecomp": (lambda: [ROOT / "bin" / "ildecomp" / "ildecomp.dll"], is_tool),
    "de4dot": (lambda: [RUNTIME / "de4dot" / "de4dot-x64.exe"], is_tool),
    # optional Python bytecode kit (PyInstaller samples); set in config\pipeline.json or on PATH
    "pyinstxtractor": (lambda: [RUNTIME / "pyinstxtractor" / "pyinstxtractor.py"] + _on_path("pyinstxtractor.py"), is_tool),
    "pycdc": (lambda: [RUNTIME / "pyinstxtractor" / "pycdc.exe"] + _on_path("pycdc"), is_tool),
    "pycdas": (lambda: [RUNTIME / "pyinstxtractor" / "pycdas.exe"] + _on_path("pycdas"), is_tool),
    "pyarmor_1shot": (lambda: [RUNTIME / "pyarmor1shot" / "oneshot" / "shot.py"], is_tool),
    # FLIRT signatures for library identification (engine.analysis.libid): capa's open-source set from setup.bat
    "flirt_sigs": (lambda: [RUNTIME / "sigs"], is_sig_dir),
}


def flirt_sig_dirs(config: Dict[str, Any]) -> List[str]:
    """Every FLIRT signature folder to use: ``tools.flirt_sigs`` (runtime\\sigs) plus the optional
    ``tools.flirt_sig_dirs`` list (e.g. an IDA ``sig\\pc`` folder on this PC). Missing folders are left out."""
    tools = config.get("tools") or {}
    found = [find("flirt_sigs", tools.get("flirt_sigs"))]
    extra = tools.get("flirt_sig_dirs") or []
    found += [expand(item) for item in ([extra] if isinstance(extra, str) else extra) if item]
    return [item for item in dict.fromkeys(found) if item and is_sig_dir(Path(item))]


def _first(candidates: Iterable[Path], test: Callable[[Path], bool]) -> str:
    return next((str(item) for item in candidates if test(item)), "")


def find(name: str, configured: Any = "", ghidra: str = "") -> str:
    """Path of ``name``, or "". A configured path that does not exist here falls back to the search.

    ``ghidra``: for ``java_home``, the Ghidra folder it must fit."""
    candidates, test = FINDERS[name]
    if name == "java_home":
        needed = java_needed(ghidra)
        test = lambda home: is_java(home, needed)  # noqa: E731
    wanted = expand(configured)
    if wanted and test(Path(wanted)):
        return wanted
    return _first(candidates(), test)


def resolve(config: Dict[str, Any]) -> Dict[str, Any]:
    """The config with every path made absolute for this PC (a new dict; ``config`` is unchanged)."""
    done = dict(config)
    tools = dict(config.get("tools") or {})
    for name in FINDERS:                 # ghidra_install_dir comes before java_home
        tools[name] = find(name, tools.get(name), tools.get("ghidra_install_dir", ""))
    tools["yara_rules"] = [expand(item) for item in tools.get("yara_rules") or [] if item]
    done["tools"] = tools
    if isinstance(config.get("dynamic"), dict):
        done["dynamic"] = dict(config["dynamic"], **{
            key: expand(config["dynamic"].get(key)) for key in ("mal_unpack32", "mal_unpack64")})
    if isinstance(config.get("yara"), dict):
        done["yara"] = dict(config["yara"], **{key: [expand(item) for item in config["yara"][key] if item]
                                              for key in ("clean_corpus", "draft_clean_dirs") if key in config["yara"]})
    return done


def ghidra_env(config: Dict[str, Any]) -> Dict[str, str]:
    """Environment for the Ghidra process: our JDK, also when no Java is installed (``JAVA_HOME_OVERRIDE`` is pyghidra's)."""
    env = dict(os.environ)
    home = str(config.get("tools", {}).get("java_home") or "")
    if home:
        env.update({"JAVA_HOME": home, "JAVA_HOME_OVERRIDE": home})
    return env


def total_ram_mb() -> int:
    """Physical memory in MiB, 0 when it cannot be read."""
    try:
        if sys.platform == "win32":
            import ctypes

            class _MemoryStatus(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            status = _MemoryStatus()
            status.dwLength = ctypes.sizeof(_MemoryStatus)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.ullTotalPhys // (1024 * 1024))
            return 0
        return int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1024 * 1024))
    except (OSError, ValueError, AttributeError):
        return 0


GHIDRA_MIN_HEAP_MB = 1024
GHIDRA_MAX_HEAP_MB = 16384
GHIDRA_RAM_PER_WORKER_MB = 4096   # heap + native (decompiler, JVM metaspace) + the engine beside it


def ghidra_heap_mb(config: Dict[str, Any], workers: int = 1) -> int:
    """-Xmx for one Ghidra export: ``ghidra.max_heap_mb`` from the config, else half the RAM shared by the workers."""
    configured = (config.get("ghidra") or {}).get("max_heap_mb")
    if isinstance(configured, int) and configured > 0:
        return configured
    ram = total_ram_mb()
    if not ram:
        return 0
    share = ram // 2 // max(1, workers)
    return max(GHIDRA_MIN_HEAP_MB, min(GHIDRA_MAX_HEAP_MB, share))


def ghidra_missing(config: Dict[str, Any]) -> str:
    """Why Ghidra cannot run here, or ""."""
    tools = config.get("tools", {})
    names = {"ghidra_install_dir": "Ghidra", "ghidra_python": "the Python environment with pyghidra (.venv)",
             "java_home": "a Java {0}+ JDK".format(java_needed(str(tools.get("ghidra_install_dir") or "")))}
    missing = [label for key, label in names.items() if not tools.get(key)]
    return "{0} not found: {1}".format(" and ".join(missing), SETUP_HINT) if missing else ""


def run_quiet(command: List[str], timeout: float = 60, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, env=env, creationflags=NO_WINDOW)


def python_ok(version: tuple = tuple(sys.version_info[:2]), bits: int = 64 if sys.maxsize > 2 ** 32 else 32) -> bool:
    return (3, 11) <= tuple(version) <= (3, 13) and bits == 64
