"""malnex setup, step 2 (started by setup.bat / setup.ps1). Standard library only.

Everything goes into this folder: ``.venv`` (Python packages) and ``runtime\\`` (YARA, Ghidra, a JDK, the .NET runtime,
7-Zip). Tools the PC already has are used instead of downloaded. Safe to run again: finished parts are skipped.
No system-wide change, no administrator rights. Speakeasy is installed (requirements.txt) but emulation stays off;
mal_unpack is never installed, and emulation, dynamic runs and the AI are never switched on.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from engine import NAME, TAGLINE, toolpaths  # noqa: E402
from engine.config import LOCAL, read_raw  # noqa: E402

COMPONENTS: Dict[str, Any] = json.loads((Path(__file__).resolve().parent / "components.json").read_text(encoding="utf-8"))
RUNTIME = toolpaths.RUNTIME
RULES = ROOT / "rules"
VENV = ROOT / ".venv"
REQUIREMENTS = ROOT / "requirements.txt"
MARKER = ".malnex-version"
RULES_RECORD = "source.json"
PARTS = ("packages", "yara", "rules", "upx", "7zip", "dotnet", "de4dot", "pyinstxtractor", "pyarmor", "sigs", "ghidra")
SIG_COMPONENTS = ("flirt_sigs_msvc_rtf", "flirt_sigs_msvc_atlmfc", "flirt_sigs_common_libs")
MAX_ROOT_LENGTH = 100            # Ghidra's own paths need about 150 of Windows' 260 characters
_print_lock = threading.Lock()


class SetupError(RuntimeError):
    pass


def say(part: str, text: str) -> None:
    with _print_lock:
        print("{0:<9} {1}".format(part, text), flush=True)


def _long(path: Path) -> str:
    text = str(Path(path).absolute())
    return text if os.name != "nt" or text.startswith("\\\\") else "\\\\?\\" + text


def remove(path: Path) -> None:
    def writable(action: Callable, name: str, _error: Any) -> None:
        os.chmod(name, stat.S_IWRITE)
        action(name)

    if Path(path).is_dir():
        shutil.rmtree(_long(path), onerror=writable)


def swap(new: Path, target: Path) -> None:
    """``new`` becomes ``target``. Antivirus may still be reading fresh files, so the rename is retried."""
    remove(target)
    for attempt in range(20):
        try:
            os.replace(_long(new), _long(target))
            return
        except PermissionError:
            if attempt == 19:
                raise SetupError("{0} is in use (antivirus or an open program): run setup again".format(target)) from None
            time.sleep(1)


def digest_ok(path: Path, spec: Dict[str, Any]) -> bool:
    for name, key in (("sha256", "sha256"), ("sha512", "sha512"), ("sha512", "sha512_base64")):
        if spec.get(key):
            wanted = base64.b64decode(spec[key]).hex() if key.endswith("base64") else spec[key].lower()
            value = hashlib.new(name)
            with open(path, "rb") as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    value.update(block)
            return value.hexdigest() == wanted
    return "sha256" not in spec and "note" in spec      # only the rules have no fixed hash


def fetch(name: str, folder: Path, offline: Optional[Path], part: str) -> Path:
    """The component's file, hash-checked. Interrupted downloads continue where they stopped."""
    spec = COMPONENTS[name]
    if offline is not None:
        path = offline / spec["file"]
        if not path.is_file():
            raise SetupError("{0} is missing from the offline folder".format(spec["file"]))
        if not digest_ok(path, spec):
            raise SetupError("{0} does not match its published hash".format(path))
        return path
    folder.mkdir(parents=True, exist_ok=True)
    path, partial = folder / spec["file"], folder / (spec["file"] + ".part")
    moving = "sha256" not in spec and "sha512" not in spec and "sha512_base64" not in spec   # rule packs: always fresh
    if not moving and path.is_file() and digest_ok(path, spec):
        return path
    if moving and partial.exists():
        partial.unlink()
    say(part, "downloading {0} {1} ({2} MB)".format(name, spec["version"], spec["mb"]))
    last: Optional[Exception] = None
    for attempt in range(5):
        have = partial.stat().st_size if partial.is_file() else 0
        headers = {"User-Agent": "malnex-setup"}
        if have:
            headers["Range"] = "bytes={0}-".format(have)
        try:
            with urllib.request.urlopen(urllib.request.Request(spec["url"], headers=headers), timeout=60) as reply:
                append = have > 0 and reply.status == 206
                expected = int(reply.headers.get("Content-Length") or 0) + (have if append else 0)
                with open(partial, "ab" if append else "wb") as handle:
                    shutil.copyfileobj(reply, handle, 1 << 20)
            if expected and partial.stat().st_size < expected:
                raise OSError("connection closed early")
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 416:                      # the partial file is already complete
                break
            last = exc
            if exc.code in (403, 404, 410):
                raise SetupError("{0}: the server answered {1} for {2}".format(name, exc.code, spec["url"])) from None
        except OSError as exc:
            last = exc
        time.sleep(2 * (attempt + 1))
    else:
        raise SetupError("{0} could not be downloaded: {1}".format(name, last))
    if not digest_ok(partial, spec):
        partial.unlink()
        raise SetupError("{0}: the download does not match its published hash, so it was refused".format(name))
    os.replace(partial, path)
    return path


def unzip(archive: Path, target: Path, strip: int, only: Optional[Callable[[str], bool]] = None) -> None:
    """Extract without the first ``strip`` path parts; a name that would leave ``target`` stops the setup."""
    with zipfile.ZipFile(archive) as source:
        for info in source.infolist():
            parts = PurePosixPath(info.filename.replace("\\", "/")).parts
            if any(part in ("..", "/") or ":" in part for part in parts):
                raise SetupError("unsafe path in {0}: {1}".format(archive.name, info.filename[:80]))
            parts = parts[strip:]
            if info.is_dir() or not parts or (only and not only("/".join(parts))):
                continue
            path = target.joinpath(*parts)
            os.makedirs(_long(path.parent), exist_ok=True)
            with source.open(info) as reader, open(_long(path), "wb") as writer:
                shutil.copyfileobj(reader, writer, 1 << 20)


def installed(folder: Path, version: str) -> bool:
    try:
        return (folder / MARKER).read_text(encoding="utf-8").strip() == version
    except OSError:
        return False


def install_zip(name: str, folder: str, strip: int, options: argparse.Namespace, part: str) -> Path:
    spec, target = COMPONENTS[name], RUNTIME / folder
    if installed(target, spec["version"]):
        return target
    archive = fetch(name, options.downloads, options.offline, part)
    say(part, "unpacking {0} {1}".format(name, spec["version"]))
    new = RUNTIME / (folder + ".new")
    remove(new)
    unzip(archive, new, strip)
    (new / MARKER).write_text(spec["version"], encoding="utf-8")
    swap(new, target)
    return target


def existing(name: str, options: argparse.Namespace, ghidra: str = "") -> str:
    """A usable copy the PC already has (never one inside ``runtime``: that is the marker's job)."""
    if options.local:
        return ""
    found = toolpaths.find(name, options.settings.get(name) or options.recorded.get(name), ghidra)
    return "" if found and RUNTIME in Path(found).parents or found == str(RUNTIME) else found


# --- the parts ---------------------------------------------------------------------------------------------------------

def _requirements_mark() -> str:
    return "{0}.{1} {2}".format(*sys.version_info[:2], hashlib.sha256(REQUIREMENTS.read_bytes()).hexdigest())


def _free_venv() -> None:
    """Refuse before deleting anything when a running malnex (UI, triage, Ghidra export) uses .venv: Windows keeps
    its DLLs locked, so a delete would stop half-way and break the venv those programs still run from. Renaming the
    folder fails as a whole while any file in it is open, so it is the check: nothing is removed when it fails."""
    if not VENV.is_dir():
        return
    moved = VENV.with_name(".venv.old")
    remove(moved)
    try:
        os.rename(_long(VENV), _long(moved))
    except OSError:
        raise SetupError(".venv is in use by a running malnex (MALNEX-UI.bat, a triage or a Ghidra export): close the "
                         "MALNEX-UI window and wait for running jobs (or cancel them), then run setup.bat again. "
                         "Nothing was removed.") from None
    os.rename(_long(moved), _long(VENV))


def install_packages(options: argparse.Namespace) -> str:
    python = toolpaths.VENV_PYTHON
    if installed(VENV, _requirements_mark()) and python.is_file():
        try:
            if toolpaths.run_quiet([str(python), "-I", "-c", "import pefile, capstone, olefile, oletools, Crypto, speakeasy, lznt1"]).returncode == 0:
                return "already installed in .venv"
        except (OSError, subprocess.SubprocessError):
            pass                          # the Python behind it is gone (folder moved): build it again
    say("packages", "creating .venv with Python {0}".format(sys.version.split()[0]))
    _free_venv()
    remove(VENV)
    done = toolpaths.run_quiet([sys.executable, "-I", "-m", "venv", str(VENV)], timeout=300)
    if done.returncode:
        raise SetupError("the Python environment could not be created: " + (done.stderr or done.stdout).strip()[-300:])
    command = [str(python), "-I", "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "--no-deps", "--require-hashes",
               "--only-binary=:all:", "-r", str(REQUIREMENTS)]
    if options.offline is not None:
        command += ["--no-index", "--find-links", str(options.offline / "wheels")]
    say("packages", "installing the pinned Python packages (40 MB, Speakeasy included)")
    done = toolpaths.run_quiet(command, timeout=1200)
    if done.returncode:
        raise SetupError("pip failed: " + (done.stderr or done.stdout).strip()[-500:])
    _install_lznt1(options)
    (VENV / MARKER).write_text(_requirements_mark(), encoding="utf-8")
    return "installed in .venv"


def _install_lznt1(options: argparse.Namespace) -> None:
    """Speakeasy imports lznt1, which PyPI has only as source: its one file is copied from the hash-checked sdist."""
    import tarfile

    archive = fetch("lznt1", options.downloads, options.offline, "packages")
    with tarfile.open(archive, "r:gz") as bundle:
        member = next((item for item in bundle.getmembers() if item.isfile() and item.name.endswith("/lznt1.py")), None)
        if member is None:
            raise SetupError("lznt1.py is missing from {0}".format(archive.name))
        code = bundle.extractfile(member).read()
    site = VENV / "Lib" / "site-packages"
    if not site.is_dir():
        raise SetupError("the .venv has no Lib\\site-packages")
    (site / "lznt1.py").write_bytes(code)


def install_yara(options: argparse.Namespace) -> str:
    found = existing("yara", options)
    if found:
        return "using " + found
    return "installed in {0}".format(install_zip("yara", "yara", 0, options, "yara"))


def install_upx(options: argparse.Namespace) -> str:
    """UPX for static unpacking (``upx -d`` decompresses a copy; nothing is executed)."""
    found = existing("upx", options)
    if found:
        return "using " + found
    return "installed in {0}".format(install_zip("upx", "upx", 1, options, "upx"))


def install_7zip(options: argparse.Namespace) -> str:
    found = existing("seven_zip", options)
    if found:
        return "using " + found
    spec, target = COMPONENTS["seven_zip"], RUNTIME / "7zip"
    if not installed(target, spec["version"]):
        reader = fetch("seven_zip_reader", options.downloads, options.offline, "7zip")
        package = fetch("seven_zip", options.downloads, options.offline, "7zip")
        new = RUNTIME / "7zip.new"
        remove(new)
        new.mkdir(parents=True)
        done = toolpaths.run_quiet([str(reader), "x", "-y", "-o" + str(new), str(package), "7z.exe", "7z.dll", "License.txt"])
        if done.returncode or not (new / "7z.exe").is_file():
            raise SetupError("7-Zip could not be unpacked: " + (done.stderr or done.stdout).strip()[-200:])
        (new / MARKER).write_text(spec["version"], encoding="utf-8")
        swap(new, target)
    return "installed in {0}".format(target)


def install_dotnet(options: argparse.Namespace) -> str:
    found = existing("dotnet", options)
    if found:
        return "using " + found
    return "installed in {0}".format(install_zip("dotnet", "dotnet", 0, options, "dotnet"))


def install_de4dot(options: argparse.Namespace) -> str:
    """de4dot-cex into runtime\\de4dot, without the AssemblyServer helpers (they execute the sample's code)."""
    spec, target = COMPONENTS["de4dot"], RUNTIME / "de4dot"
    if not installed(target, spec["version"]):
        archive = fetch("de4dot", options.downloads, options.offline, "de4dot")
        say("de4dot", "unpacking de4dot {0} (static parts only)".format(spec["version"]))
        new = RUNTIME / "de4dot.new"
        remove(new)
        unzip(archive, new, 0, lambda name: not PurePosixPath(name.replace("\\", "/")).name.lower().startswith("assemblyserver")
              and not name.lower().endswith(".pdb"))
        if not (new / "de4dot-x64.exe").is_file():
            raise SetupError("de4dot-x64.exe is missing from the download")
        (new / MARKER).write_text(spec["version"], encoding="utf-8")
        swap(new, target)
    if any(target.rglob("AssemblyServer*")):
        raise SetupError("de4dot's AssemblyServer helpers are present in {0}: remove them".format(target))
    return "installed in {0} (static mode only)".format(target)


def install_pyinstxtractor(options: argparse.Namespace) -> str:
    spec, target = COMPONENTS["pyinstxtractor"], RUNTIME / "pyinstxtractor"
    if not installed(target, spec["version"]):
        script = fetch("pyinstxtractor", options.downloads, options.offline, "pyinstxtractor")
        new = RUNTIME / "pyinstxtractor.new"
        remove(new)
        new.mkdir(parents=True)
        shutil.copyfile(script, new / "pyinstxtractor.py")
        (new / MARKER).write_text(spec["version"], encoding="utf-8")
        swap(new, target)
    return "installed in {0}".format(target)


def install_sigs(options: argparse.Namespace) -> str:
    """capa's FLIRT signatures (library identification, engine\\analysis\\libid.py) into runtime\\sigs."""
    target = RUNTIME / "sigs"
    version = " ".join(COMPONENTS[name]["version"] + ":" + COMPONENTS[name]["file"] for name in SIG_COMPONENTS)
    if not installed(target, version):
        new = RUNTIME / "sigs.new"
        remove(new)
        new.mkdir(parents=True)
        for name in SIG_COMPONENTS:
            shutil.copyfile(fetch(name, options.downloads, options.offline, "sigs"), new / COMPONENTS[name]["file"])
        (new / MARKER).write_text(version, encoding="utf-8")
        swap(new, target)
    return "{0} signature files in {1}".format(len(SIG_COMPONENTS), target)


def install_pyarmor(options: argparse.Namespace) -> str:
    target = install_zip("pyarmor_1shot", "pyarmor1shot", 0, options, "pyarmor")
    if not (target / "oneshot" / "shot.py").is_file() or not (target / "oneshot" / "pyarmor-1shot.exe").is_file():
        raise SetupError("oneshot\\shot.py or pyarmor-1shot.exe missing from the download")
    return "installed in {0}".format(target)


def install_ghidra(options: argparse.Namespace) -> str:
    ghidra = existing("ghidra_install_dir", options)
    if ghidra and toolpaths.ghidra_version(Path(ghidra)).split(".")[0] != COMPONENTS["ghidra"]["version"].split(".")[0]:
        say("ghidra", "{0} is version {1}, not {2}.x: installing our own".format(
            ghidra, toolpaths.ghidra_version(Path(ghidra)) or "?", COMPONENTS["ghidra"]["version"].split(".")[0]))
        ghidra = ""
    java = existing("java_home", options, ghidra)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(lambda: java or str(install_zip("jdk", "jdk", 1, options, "ghidra")))
        second = pool.submit(lambda: ghidra or str(install_zip("ghidra", "ghidra", 1, options, "ghidra")))
        java, ghidra = first.result(), second.result()
    return "using {0} with the JDK in {1}".format(ghidra, java)


def _rule_names(text: str) -> List[str]:
    return re.findall(r"(?m)^\s*(?:private\s+|global\s+)*rule\s+(\w+)", text)


MALPEDIA_PACK = "malpedia_win.yar"
FORGE_PACK = "yaraforge_core.yar"


def _latest_packs(options: argparse.Namespace, yara: str) -> Dict[str, str]:
    """The latest Malpedia and YARA-Forge packs into ``rules\\`` (vendored ``rule_update``). ``{pack: summary}``;
    a pack that could not be fetched is missing from the result and its old file stays."""
    from ida_ai_malware_analyst_plugin.core import rule_update

    fp_dirs = () if options.no_fp_check else rule_update.default_fp_dirs()
    done: Dict[str, str] = {}
    RULES.mkdir(exist_ok=True)
    for name, pack in (("malpedia", MALPEDIA_PACK), ("yara_forge", FORGE_PACK)):
        try:
            archive = fetch(name, options.downloads, options.offline, "rules")
            say("rules", "building {0} (each rule compiled{1})".format(
                pack, "" if not fp_dirs else ", then checked against System32/SysWOW64: a few minutes"))
            if name == "malpedia":
                summary = rule_update.update_rule_pack(RULES, Path(yara), str(archive), fp_dirs).summary().splitlines()[0]
            else:
                summary = rule_update.update_yaraforge(RULES, Path(yara), str(archive), fp_dirs)
            done[pack] = summary
            say("rules", summary)
        except (SetupError, RuntimeError, OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
            say("rules", "{0} not updated ({1}); the previous file, if any, stays".format(pack, exc))
    return done


def install_rules(options: argparse.Namespace, yara: str = "") -> str:
    """Rules into ``rules\\``: the latest Malpedia and YARA-Forge packs, then the Yara_Repo files. Each must compile;
    a locally changed Yara_Repo file is backed up first."""
    yara = yara or toolpaths.find("yara", options.settings.get("yara") or options.recorded.get("yara"))
    if not yara:
        raise SetupError("YARA is needed to check the rules")
    record_path = RULES / RULES_RECORD
    record = json.loads(record_path.read_text(encoding="utf-8")) if record_path.is_file() else {}
    # Every setup run gets the latest rules: there is no "already there" shortcut and no separate update command.
    packs = _latest_packs(options, yara)
    archive = fetch("rules", options.downloads, options.offline, "rules")
    work = RUNTIME / "rules.new"
    remove(work)
    skip = {MALPEDIA_PACK} if MALPEDIA_PACK in packs else set()      # Malpedia itself is fresher than the repo copy
    unzip(archive, work, 1, lambda name: "/" not in name and name.lower().endswith((".yar", ".yara"))
          and name.lower() not in skip)
    (work / "probe.bin").write_bytes(b"MZ" + b"\0" * 62)
    kept: Dict[str, str] = {}
    rejected: Dict[str, str] = {}
    try:
        files = sorted((path for path in work.iterdir() if path.suffix.lower() in (".yar", ".yara")),
                       key=lambda path: (path.name.lower() != "user_rules.yar", path.name.lower()))
        known: set = set()
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            names = _rule_names(text)
            if re.search(r'(?m)^\s*include\s+"', text):
                rejected[path.name] = "it includes other files"
            elif names and known.issuperset(names):
                rejected[path.name] = "its rules are already in user_rules.yar"
            else:
                done = toolpaths.run_quiet([yara, "-w", str(path), str(work / "probe.bin")], timeout=300)
                if done.returncode:
                    rejected[path.name] = "does not compile: " + (done.stderr or "").strip().replace(str(work) + os.sep, "")[:200]
                else:
                    kept[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
                    if path.name.lower() == "user_rules.yar":
                        known.update(names)
        if not kept:
            raise SetupError("no usable rule file in the download")
        RULES.mkdir(exist_ok=True)
        for name, digest in list(kept.items()):
            target = RULES / name
            if name.lower() == "user_rules.yar" and target.is_file():
                # rules appended on this PC after AI analysis are kept: the refreshed file gets them back at its end
                from engine.yara import user_rules

                merged, names = user_rules.merge_local(
                    (work / name).read_text(encoding="utf-8", errors="replace"),
                    target.read_text(encoding="utf-8", errors="replace"))
                if names:
                    trial = work / (name + ".merged")
                    trial.write_text(merged, encoding="utf-8")
                    if toolpaths.run_quiet([yara, "-w", str(trial), str(work / "probe.bin")], timeout=300).returncode == 0:
                        os.replace(trial, work / name)
                        digest = kept[name] = hashlib.sha256((work / name).read_bytes()).hexdigest()
                        say("rules", "user_rules.yar: kept {0} rule(s) added on this PC ({1})".format(
                            len(names), ", ".join(names[:4]) + (" ..." if len(names) > 4 else "")))
                    else:
                        say("rules", "user_rules.yar: the rules added on this PC do not compile with the new file; "
                                     "they stay in the backup copy")
            if target.is_file():
                current = hashlib.sha256(target.read_bytes()).hexdigest()
                if current == digest:
                    continue
                if current != (record.get("files") or {}).get(name):
                    backup = RULES / "{0}.{1}.bak".format(name, time.strftime("%Y%m%d-%H%M%S"))
                    shutil.copy2(target, backup)
                    say("rules", "{0} was changed on this PC: kept a copy as {1}".format(name, backup.name))
            shutil.copyfile(work / name, str(target) + ".new")
            os.replace(str(target) + ".new", target)
        for name, digest in (record.get("files") or {}).items():       # gone from the release, unchanged here
            old = RULES / name
            if name not in kept and name not in skip and old.is_file() and hashlib.sha256(old.read_bytes()).hexdigest() == digest:
                old.unlink()
        record_path.write_text(json.dumps({"url": COMPONENTS["rules"]["url"], "date": time.strftime("%Y-%m-%d"),
                                           "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                                           "files": kept, "left_out": rejected,
                                           "packs": {pack: {"url": COMPONENTS[key]["url"], "date": time.strftime("%Y-%m-%d"),
                                                            "summary": packs[pack]}
                                                     for key, pack in (("malpedia", MALPEDIA_PACK), ("yara_forge", FORGE_PACK))
                                                     if pack in packs}}, indent=2), encoding="utf-8")
    finally:
        remove(work)
    for name, why in rejected.items():
        say("rules", "left out {0}: {1}".format(name, why))
    return "{0} files in {1} (Malpedia: {2}, YARA-Forge: {3}, Yara_Repo: {4})".format(
        len(kept) + len(packs), RULES, "latest" if MALPEDIA_PACK in packs else "not updated",
        "latest" if FORGE_PACK in packs else "not updated", len(kept))


# --- settings, offline bundle ------------------------------------------------------------------------------------------

def write_settings(options: argparse.Namespace) -> None:
    """Only the paths given on the command line go into config\\pipeline.json; everything else is found automatically."""
    given = {key: value for key, value in options.settings.items() if value}
    if options.rules:
        given["yara_rules"] = ["rules", str(Path(options.rules).resolve()), "families"]
    path = ROOT / "config" / LOCAL
    config = json.loads(path.read_text(encoding="utf-8-sig")) if path.is_file() else {}
    listed = (config.get("tools") or {}).get("yara_rules")
    if listed and "yara_rules" not in given and not any(
            (Path(entry) if Path(entry).is_absolute() else ROOT / entry).resolve() == RULES.resolve() for entry in listed):
        # the refreshed rules always count; a folder with its own (older) copy of a managed pack would only duplicate them
        given["yara_rules"] = ["rules"] + [entry for entry in listed if not any(
            ((Path(entry) if Path(entry).is_absolute() else ROOT / entry) / pack).is_file() for pack in (MALPEDIA_PACK, FORGE_PACK))]
        say("settings", "yara_rules did not include rules\\ (the rules setup refreshes): added it")
    if given:
        if path.is_file():
            shutil.copy2(path, str(path) + ".bak")
        config.setdefault("tools", {}).update(given)
        path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        say("settings", "wrote {0}".format(path))
    if options.mcp_dir:
        folder = Path(options.mcp_dir).resolve()
        tools = toolpaths.resolve(read_raw())["tools"]
        server = {"command": str(toolpaths.VENV_PYTHON), "cwd": str(folder),
                  "args": ["ghidra_headless_mcp.py", "--ghidra-install-dir", tools["ghidra_install_dir"]],
                  "env": {"JAVA_HOME_OVERRIDE": tools["java_home"], "JAVA_HOME": tools["java_home"]}}
        from engine.install import agents

        for target in (ROOT / ".mcp.json", ROOT / ".gemini" / "settings.json", ROOT / ".codex" / "config.toml"):
            if target.is_file():
                shutil.copy2(target, str(target) + ".bak")
        for target in agents.write_mcp(server):
            say("settings", "wrote {0}".format(target))
    try:
        from engine.install import agents

        agents.sync()
        say("agents", "skills ready for Claude Code, Codex CLI and Gemini CLI")
    except OSError as exc:
        say("agents", "could not copy .agents\\skills to .claude\\skills: {0}".format(exc))


def download_only(folder: Path) -> int:
    """Everything a PC without internet needs. The packages are for the bundled Python 3.12."""
    folder.mkdir(parents=True, exist_ok=True)
    names = [name for name in COMPONENTS if name != "note"]
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(lambda name: fetch(name, folder, None, "download"), names))
    done = toolpaths.run_quiet([sys.executable, "-I", "-m", "pip", "download", "--disable-pip-version-check", "--no-deps", "--require-hashes",
                                "--only-binary=:all:", "--python-version", "3.12", "--platform", "win_amd64", "-r", str(REQUIREMENTS),
                                "-d", str(folder / "wheels")], timeout=1200)
    if done.returncode:
        raise SetupError("pip failed: " + (done.stderr or done.stdout).strip()[-500:])
    print('\nCopy the malnex folder and "{0}" to the other PC, then run there:\n  setup.bat --offline "<that folder>"'.format(folder))
    return 0


def options_of(arguments: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="setup.bat", description="Set malnex up on this PC. With no options: use what the PC has, "
                                     "download the rest (up to 800 MB; about 2 GB on disk).")
    parser.add_argument("--local", action="store_true", help="ignore tools installed on this PC: put everything in runtime\\")
    parser.add_argument("--skip", nargs="+", default=[], choices=PARTS, help="parts to leave out")
    parser.add_argument("--update-rules", action="store_true", help=argparse.SUPPRESS)   # old name: every setup refreshes the rules
    parser.add_argument("--rules-only", action="store_true",
                        help="only refresh the YARA rules (latest Malpedia, YARA-Forge, Yara_Repo); a full setup does this too")
    parser.add_argument("--no-fp-check", action="store_true",
                        help="skip the System32/SysWOW64 check of the Malpedia and YARA-Forge rules (faster, more false positives)")
    parser.add_argument("--download-only", metavar="FOLDER", help="only download, for a PC without internet")
    parser.add_argument("--offline", metavar="FOLDER", type=Path, help="install from a --download-only folder")
    parser.add_argument("--keep-downloads", action="store_true", help="keep runtime\\downloads")
    parser.add_argument("--no-self-test", action="store_true", help="skip the triage of a clean Windows file at the end")
    parser.add_argument("--yara", default="", help="yara64.exe to use")
    parser.add_argument("--rules", default="", help="extra folder with your own .yar files (the downloaded rules are still refreshed and used)")
    parser.add_argument("--ghidra-dir", default="", help="Ghidra folder to use")
    parser.add_argument("--java-home", default="", help="JDK folder to use")
    parser.add_argument("--mcp-dir", default="", help="ghidra-headless-mcp folder: writes the MCP entry for Claude Code, Codex CLI and Gemini CLI (optional)")
    options = parser.parse_args(arguments)
    options.settings = {"yara": options.yara, "ghidra_install_dir": options.ghidra_dir, "java_home": options.java_home}
    for key, value in options.settings.items():
        if value:
            options.settings[key] = str(Path(value).resolve())
            if toolpaths.find(key, options.settings[key]) != options.settings[key]:
                parser.error("not usable as {0}: {1}".format(key, value))
    if options.rules and not Path(options.rules).is_dir():
        parser.error("--rules: no such folder: " + options.rules)
    if options.mcp_dir and not (Path(options.mcp_dir) / "ghidra_headless_mcp.py").is_file():
        parser.error("--mcp-dir: ghidra_headless_mcp.py is not in " + options.mcp_dir)
    options.recorded = read_raw().get("tools") or {}
    options.downloads = RUNTIME / "downloads"
    return options


def main() -> int:
    options = options_of()
    if not toolpaths.python_ok():
        print("ERROR: 64-bit Python 3.11 - 3.13 is needed; start setup.bat, it finds or downloads one.")
        return 1
    try:
        if options.download_only:
            return download_only(Path(options.download_only).resolve())
    except SetupError as exc:
        print("ERROR: {0}".format(exc))
        return 1
    if options.rules_only:
        options.update_rules = True
        RUNTIME.mkdir(exist_ok=True)
        print("{0}: updating the YARA rules (latest Malpedia, YARA-Forge and Yara_Repo) in {1}\n".format(NAME, RULES))
        try:
            say("rules", "ok: " + install_rules(options))
        except (SetupError, OSError, subprocess.SubprocessError, ValueError, zipfile.BadZipFile) as exc:
            say("rules", "FAILED: {0}".format(exc))
            return 1
        finally:
            if not options.keep_downloads:
                remove(options.downloads)
        return 0
    print("{0} - {1}\nSetup in {2}\n".format(NAME, TAGLINE, ROOT))
    if len(str(ROOT)) > MAX_ROOT_LENGTH:
        print("NOTE: this folder's path is long ({0} characters); a short one such as C:\\malnex is safer for Ghidra.\n".format(len(str(ROOT))))
    RUNTIME.mkdir(exist_ok=True)
    free = shutil.disk_usage(ROOT).free / 1e9
    if "ghidra" not in options.skip and free < 3 and not (RUNTIME / "ghidra").is_dir() and not existing("ghidra_install_dir", options):
        print("ERROR: {0:.1f} GB free; Ghidra and its JDK need about 3 GB during setup.".format(free))
        return 1

    failed: Dict[str, str] = {}

    def part(name: str, action: Callable[[], str]) -> None:
        if name in options.skip:
            say(name, "skipped")
            return
        try:
            say(name, "ok: " + action())
        except (SetupError, OSError, subprocess.SubprocessError, ValueError, zipfile.BadZipFile) as exc:
            failed[name] = str(exc)
            say(name, "FAILED: {0}".format(exc))

    def yara_then_rules() -> None:
        part("yara", lambda: install_yara(options))
        part("rules", lambda: install_rules(options))

    # independent parts side by side; the big downloads mostly wait for the network
    with ThreadPoolExecutor(3) as pool:
        jobs = [pool.submit(part, "ghidra", lambda: install_ghidra(options)), pool.submit(part, "packages", lambda: install_packages(options)),
                pool.submit(yara_then_rules), pool.submit(part, "7zip", lambda: install_7zip(options)),
                pool.submit(part, "upx", lambda: install_upx(options)),
                pool.submit(part, "dotnet", lambda: install_dotnet(options)), pool.submit(part, "de4dot", lambda: install_de4dot(options)),
                pool.submit(part, "pyinstxtractor", lambda: install_pyinstxtractor(options)),
                pool.submit(part, "pyarmor", lambda: install_pyarmor(options)),
                pool.submit(part, "sigs", lambda: install_sigs(options))]
        for job in jobs:
            job.result()
    try:
        write_settings(options)
    except (OSError, ValueError) as exc:
        failed["settings"] = str(exc)
        say("settings", "FAILED: {0}".format(exc))
    if failed:
        print("\nSetup is not complete: {0}. Fix the cause and run setup.bat again; finished parts are kept.".format(", ".join(failed)))
        return 1
    if not options.keep_downloads:
        remove(options.downloads)
    if "packages" in options.skip:
        return 0
    print("\nChecking the result", flush=True)
    command = [str(toolpaths.VENV_PYTHON), "-I", str(Path(__file__).resolve().parent / "doctor.py")]
    return subprocess.run(command + ([] if options.no_self_test else ["--self-test"])).returncode


if __name__ == "__main__":
    sys.exit(main())
