"""PyInstaller bundles (L2): read the CArchive, list what is bundled and hand the entry scripts on as .pyc files.

CArchive: a cookie ``MEI\\x0c\\x0b\\x0a\\x0b\\x0e`` at the end of the package. PyInstaller 2.0: ``!8siiii`` (magic,
package length, TOC offset, TOC length, python version); 2.1+: ``!8sIIii64s`` (+ python DLL name). TOC entries
``!iIIIBc`` + name: entry size, offset, compressed size, size, zlib flag, type code (s script, m/M module/package,
b/B binary, z/Z PYZ/zip, x data, d dependency, o option, l splash).

Entry scripts (``s``) are marshalled code objects without a pyc header: a header for the bundle's Python version is
put in front so pycdc / decompyle3 can read them. The PYZ table of contents is read with a minimal marshal reader that
only understands data types (tuple, list, dict, str, bytes, int, None, bools) and refuses code objects; nothing is
unmarshalled with ``marshal`` and nothing from the sample is imported or run. Strings of the entry scripts are found by a
raw scan of the marshal bytes. Encrypted PYZ (tinyaes, PyInstaller < 6): reported, key recorded when it is in the
archive; nothing is decrypted.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engine.lang import LangResult
from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
MAX_DATA = 512 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_INFLATE = 32 * 1024 * 1024
MAX_CHILDREN = 12
SECONDS = 30.0
EXTRACTOR_SECONDS = 120.0
PYCDC_SECONDS = 60.0
TOOLS_BUDGET = 240.0
MAX_PYZ_ARMORED = 400
MAX_COMBINED = 8 * 1024 * 1024
#: pycdc output that means the decompilation is not complete
PARTIAL = ("# WARNING: Decompyle incomplete", "Unsupported opcode", "Unsupported Node type", "Error decompyling")

#: (major, minor) -> pyc magic number (importlib.util.MAGIC_NUMBER of the final release)
PYC_MAGIC = {
    (2, 7): 62211, (3, 3): 3230, (3, 4): 3310, (3, 5): 3351, (3, 6): 3379, (3, 7): 3394, (3, 8): 3413, (3, 9): 3425,
    (3, 10): 3439, (3, 11): 3495, (3, 12): 3531, (3, 13): 3571, (3, 14): 3627,
}
TYPES = {"s": "script", "m": "module", "M": "package", "b": "binary", "B": "binary (dependency)", "z": "PYZ",
         "Z": "zipfile", "x": "data", "d": "dependency", "o": "option", "l": "splash", "n": "symlink"}

#: bundled module / library name -> (label, weight)
SUSPICIOUS_MODULES: Tuple[Tuple[str, str, int], ...] = (
    (r"^pynput(\.|$)", "keyboard/mouse hook library (pynput): keylogger capability", 5),
    (r"^keyboard(\.|$)", "keyboard hook library (keyboard): keylogger capability", 4),
    (r"^(pyHook|pyWinhook)(\.|$)", "Windows hook library (pyHook): keylogger capability", 4),
    (r"^browser_cookie3(\.|$)", "browser cookie stealer library (browser_cookie3)", 6),
    (r"^(win32crypt|_win32crypt)(\.|$)", "DPAPI decryption (win32crypt): browser password / cookie theft", 4),
    (r"^discord_webhook(\.|$)|^dhooks(\.|$)", "Discord webhook client library", 4),
    (r"^(telebot|telegram|aiogram|pyrogram|telethon)(\.|$)", "Telegram bot library (exfiltration / C2 channel)", 3),
    (r"^mss(\.|$)|^pyscreenshot(\.|$)", "screenshot library", 2),
    (r"^(pyautogui)(\.|$)", "desktop automation / screenshot library (pyautogui)", 1),
    (r"^(cv2)(\.|$)", "OpenCV (webcam capture possible)", 1),
    (r"^(sounddevice|pyaudio)(\.|$)", "microphone capture library", 2),
    (r"^(Crypto|Cryptodome)\.Cipher(\.|$)", "PyCryptodome ciphers (Chrome AES-GCM decryption is a common use)", 1),
    (r"^(pyperclip|win32clipboard)(\.|$)", "clipboard access (clipper)", 2),
)
SUSPICIOUS_STRINGS: Tuple[Tuple[str, str, int], ...] = (
    (r"discord(app)?\.com/api/webhooks/", "Discord webhook URL", 6),
    (r"api\.telegram\.org/bot", "Telegram bot API URL", 5),
    (r"\\(Google\\Chrome|Microsoft\\Edge|BraveSoftware\\Brave-Browser)\\User Data|Login Data|Local State|encrypted_key",
     "browser credential store paths", 4),
    (r"(Exodus|Electrum|MetaMask|atomic\\Local Storage|wallet\.dat)", "crypto wallet paths", 4),
    (r"CryptUnprotectData", "DPAPI CryptUnprotectData", 3),
    (r"(SetWindowsHookEx|GetAsyncKeyState)", "keyboard hook API", 3),
    (r"(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection)", "process injection API via ctypes", 4),
    (r"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Run-key persistence", 3),
    (r"(pastebin\.com/raw|transfer\.sh|anonfiles|gofile\.io)", "paste / file-drop exfiltration host", 3),
)


class _Bad(Exception):
    pass


# ---------------------------------------------------------------- cookie / TOC
def _cookie(data: bytes) -> Optional[Dict[str, Any]]:
    pos = data.rfind(COOKIE)
    while pos >= 0:
        for size, fmt in ((88, "!8sIIii64s"), (24, "!8siiii")):
            if pos + size > len(data):
                continue
            fields = struct.unpack_from(fmt, data, pos)
            length, toc, toc_len, pyvers = fields[1], fields[2], fields[3], fields[4]
            start = pos + size - length
            if not (0 <= start < pos and 0 <= toc and toc_len >= 0 and start + toc + toc_len <= pos + size):
                continue
            if size == 88 and not (re.match(rb"^[\w.\-]{1,63}\x00", fields[5] + b"\x00") or fields[5].strip(b"\x00") == b""):
                continue
            out = {"offset": pos, "layout": "2.1+" if size == 88 else "2.0", "package_start": start, "package_length": length,
                   "toc_offset": toc, "toc_length": toc_len, "pyvers": pyvers}
            if size == 88:
                out["python_dll"] = fields[5].split(b"\x00")[0].decode("latin-1", "replace")
            return out
        pos = data.rfind(COOKIE, 0, pos)
    return None


def _py_version(pyvers: int) -> Optional[Tuple[int, int]]:
    if pyvers >= 100:
        return pyvers // 100, pyvers % 100
    if 20 <= pyvers < 100:
        return pyvers // 10, pyvers % 10
    return None


def _toc(data: bytes, cookie: Dict[str, Any]) -> List[Dict[str, Any]]:
    start = cookie["package_start"]
    off = start + cookie["toc_offset"]
    end = off + cookie["toc_length"]
    entries: List[Dict[str, Any]] = []
    while off + 18 <= end and len(entries) < MAX_ENTRIES:
        size, pos, csize, usize, flag, code = struct.unpack_from("!iIIIBc", data, off)
        if size < 18 or off + size > end:
            break
        name = data[off + 18:off + size].split(b"\x00")[0].decode("utf-8", "replace")
        entries.append({"name": name, "type": code.decode("latin-1"), "offset": start + pos, "csize": csize,
                        "size": usize, "compressed": bool(flag)})
        off += size
    return entries


def _entry_bytes(data: bytes, entry: Dict[str, Any], limit: int = MAX_INFLATE) -> Optional[bytes]:
    raw = data[entry["offset"]:entry["offset"] + entry["csize"]]
    if len(raw) != entry["csize"]:
        return None
    if not entry["compressed"]:
        return raw[:limit]
    try:
        inflater = zlib.decompressobj()
        out = inflater.decompress(raw, limit)
        return out
    except zlib.error:
        return None


# ---------------------------------------------------------------- minimal safe marshal (data types only)
class _Marshal:
    def __init__(self, data: bytes, offset: int = 0) -> None:
        self.data, self.off, self.refs, self.depth = data, offset, [], 0

    def _take(self, n: int) -> bytes:
        if n < 0 or self.off + n > len(self.data):
            raise _Bad("eof")
        chunk = self.data[self.off:self.off + n]
        self.off += n
        return chunk

    def _u32(self) -> int:
        return struct.unpack("<i", self._take(4))[0]

    def read(self) -> Any:
        self.depth += 1
        if self.depth > 40:
            raise _Bad("too deep")
        try:
            code = self._take(1)[0]
            flag, kind = code & 0x80, chr(code & 0x7F)
            slot = None
            if flag and kind in "([{":
                slot = len(self.refs)
                self.refs.append(None)
            value = self._read(kind)
            if flag:
                if slot is None:
                    self.refs.append(value)
                else:
                    self.refs[slot] = value
            return value
        finally:
            self.depth -= 1

    def _read(self, kind: str) -> Any:
        if kind == "N":
            return None
        if kind in "TF":
            return kind == "T"
        if kind == "i":
            return self._u32()
        if kind == "l":
            n = self._u32()
            value = 0
            for i in range(abs(n)):
                value |= struct.unpack("<H", self._take(2))[0] << (15 * i)
            return -value if n < 0 else value
        if kind in "zZ":
            return self._take(self._take(1)[0]).decode("latin-1")
        if kind in "aAt":
            return self._take(self._u32()).decode("latin-1")
        if kind == "u":
            return self._take(self._u32()).decode("utf-8", "replace")
        if kind == "s":
            return self._take(self._u32())
        if kind == ")":
            return tuple(self.read() for _ in range(self._take(1)[0]))
        if kind in "([":
            n = self._u32()
            if n < 0 or n > 1_000_000:
                raise _Bad("bad length")
            items = [self.read() for _ in range(n)]
            return tuple(items) if kind == "(" else items
        if kind == "{":
            out = {}
            while True:
                if self.off < len(self.data) and self.data[self.off] == 0x30:   # TYPE_NULL ends the dict
                    self.off += 1
                    return out
                key = self.read()
                out[key if isinstance(key, (str, bytes, int, tuple)) else repr(key)] = self.read()
        if kind == "r":
            index = self._u32()
            if not 0 <= index < len(self.refs):
                raise _Bad("bad ref")
            return self.refs[index]
        raise _Bad("unsupported marshal type {0!r}".format(kind))   # code objects ('c') and floats are refused


def _marshal_strings(blob: bytes, limit: int = 4000) -> List[str]:
    """Printable str/bytes constants of a marshalled code object, by a raw scan of the type codes (no unmarshalling)."""
    found: List[str] = []
    seen = set()
    n = len(blob)
    i = 0
    while i < n - 2 and len(found) < limit:
        kind = blob[i] & 0x7F
        length, start = -1, 0
        if kind in (0x7A, 0x5A):                     # z Z: short ascii
            length, start = blob[i + 1], i + 2
        elif kind in (0x61, 0x41, 0x74, 0x75, 0x73) and i + 5 <= n:   # a A t u s
            length, start = struct.unpack_from("<I", blob, i + 1)[0], i + 5
        if 4 <= length <= 4096 and start + length <= n:
            chunk = blob[start:start + length]
            try:
                text = chunk.decode("utf-8")
            except UnicodeDecodeError:
                text = ""
            if text and text.isprintable() and sum(ch.isalnum() for ch in text) >= max(3, len(text) // 3):
                if text not in seen:
                    seen.add(text)
                    found.append(text)
                i = start + length
                continue
        i += 1
    return found


def _pyc_header(major_minor: Optional[Tuple[int, int]], pyz_magic: Optional[bytes]) -> Tuple[bytes, str]:
    if pyz_magic and len(pyz_magic) == 4 and pyz_magic[2:] == b"\r\n":
        magic, source = pyz_magic, "PYZ header"
        number = struct.unpack("<H", magic[:2])[0]
        # the PYZ magic is what the bundled interpreter wrote: it decides the header layout over the cookie's version
        major_minor = next((k for k, v in PYC_MAGIC.items() if v == number),
                           (3, 7) if number >= 3394 else (3, 3) if 3230 <= number < 3394 else (2, 7))
    elif major_minor in PYC_MAGIC:
        magic, source = struct.pack("<H", PYC_MAGIC[major_minor]) + b"\r\n", "version table"
    else:
        return b"", "unknown python version"
    if major_minor >= (3, 7):
        return magic + b"\x00" * 12, source
    if major_minor >= (3, 3):
        return magic + b"\x00" * 8, source
    return magic + b"\x00" * 4, source


def _pyz(data: bytes, entry: Dict[str, Any], notes: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"name": entry["name"], "modules": 0}
    raw = data[entry["offset"]:entry["offset"] + entry["csize"]]
    if raw[:4] != b"PYZ\x00" or len(raw) < 12:
        out["error"] = "no PYZ header"
        return out
    out["pyc_magic"] = raw[4:8].hex()
    toc_off = struct.unpack(">i", raw[8:12])[0]
    try:
        toc = _Marshal(raw, toc_off).read()
    except (_Bad, UnicodeDecodeError, struct.error) as exc:
        notes.append("PYZ TOC not readable: {0}".format(exc))
        out["error"] = str(exc)
        return out
    items = list(toc.items()) if isinstance(toc, dict) else list(toc) if isinstance(toc, (list, tuple)) else []
    names: List[str] = []
    encrypted = 0
    sampled = 0
    for item in items:
        if not (isinstance(item, (list, tuple)) and len(item) == 2):
            continue
        name, info = item
        if isinstance(name, bytes):
            name = name.decode("latin-1")
        names.append(str(name))
        if isinstance(info, (list, tuple)) and len(info) == 3 and all(isinstance(v, int) for v in info):
            # (name, is package, absolute offset in the sample, stored length): for the PyArmor step
            out.setdefault("module_table", []).append((str(name), info[0], entry["offset"] + info[1], info[2]))
        if sampled < 4 and isinstance(info, (list, tuple)) and len(info) == 3 and all(isinstance(v, int) for v in info):
            sampled += 1
            blob = raw[info[1]:info[1] + min(info[2], 4096)]
            try:
                zlib.decompressobj().decompress(blob, 16)
            except zlib.error:
                encrypted += 1
    out["modules"] = len(names)
    out["module_names"] = names
    out["encrypted"] = sampled > 0 and encrypted == sampled
    return out


def _crypto_key(data: bytes, entries: List[Dict[str, Any]]) -> Optional[str]:
    for entry in entries:
        if entry["name"].split(".")[-1] == "pyimod00_crypto_key" or entry["name"] == "pyimod00_crypto_key":
            blob = _entry_bytes(data, entry, 1 << 20) or b""
            for text in _marshal_strings(blob):
                if 16 <= len(text) <= 32 and text not in ("pyimod00_crypto_key", "<module>") and not text.endswith(".py"):
                    return text
    return None


def _top_modules(names: List[str]) -> List[str]:
    return sorted({re.split(r"[./\\]", name)[0] for name in names if name})


# ---------------------------------------------------------------- optional external tools (separate processes)
def _tools() -> Dict[str, str]:
    """pyinstxtractor / pycdc / pycdas paths from config + toolpaths ("" when missing). Never raises."""
    found = {"pyinstxtractor": "", "pycdc": "", "pycdas": "", "enabled": "1"}
    try:
        from engine import config as config_module, toolpaths
        raw = config_module.read_raw()
        if (raw.get("lang") or {}).get("external_tools", True) is False:
            found["enabled"] = ""
        tools = raw.get("tools") or {}
        for name in ("pyinstxtractor", "pycdc", "pycdas"):
            found[name] = toolpaths.find(name, tools.get(name))
    except Exception:
        pass
    return found


def _run(command: List[str], cwd: Path, timeout: float) -> Tuple[Optional[int], bytes, str]:
    """(returncode or None on timeout/error, stdout bytes, short error). No window, no stdin, no shell."""
    try:
        done = subprocess.run(command, cwd=str(cwd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")[-300:]
    except subprocess.TimeoutExpired:
        return None, b"", "timeout after {0:.0f} s".format(timeout)
    except OSError as exc:
        return None, b"", "{0}: {1}".format(type(exc).__name__, exc)


def _unsafe_names(entries: List[Dict[str, Any]]) -> List[str]:
    """CArchive names that pyinstxtractor would write outside its folder (it only strips a leading '/')."""
    bad = []
    for entry in entries:
        name = entry["name"].replace("\\", "/")
        if ".." in name.split("/") or re.match(r"^([A-Za-z]:|/|//)", name) or "\x00" in name:
            bad.append(entry["name"])
    return bad


def _extractor(tool: str, data: bytes, case: Path, work: Path, entries: List[Dict[str, Any]],
               status: Dict[str, Any]) -> Optional[Path]:
    """Run pyinstxtractor in the work folder (its own process, -I). Returns the extraction folder or None."""
    unsafe = _unsafe_names(entries)
    if unsafe:
        status["pyinstxtractor"] = "skipped: {0} entry name(s) would escape the folder, e.g. {1!r}".format(len(unsafe), unsafe[0][:80])
        return None
    sample = case / "sample.bin"
    if not (sample.is_file() and sample.stat().st_size == len(data)):
        sample = work / "sample.bin"
        sample.write_bytes(data)
    code, stdout, error = _run([sys.executable, "-I", tool, str(sample.resolve())], work, EXTRACTOR_SECONDS)
    text = stdout.decode("utf-8", "replace")
    folder = work / (sample.name + "_extracted")
    if code is None or not folder.is_dir():
        status["pyinstxtractor"] = "failed: " + (error or "exit {0}".format(code))
        return None
    status["pyinstxtractor"] = "ok" if "Successfully extracted" in text else "partial (exit {0})".format(code)
    status["pyinstxtractor_python"] = "{0}.{1}".format(*sys.version_info[:2])
    if "Skipping pyz extraction" in text:
        status["pyz_extracted"] = False
        status["pyz_note"] = "PYZ not extracted: bundle Python differs from the engine's Python {0}.{1}".format(*sys.version_info[:2])
    elif "Unmarshalling FAILED" in text:
        status["pyz_extracted"] = False
        status["pyz_note"] = "PYZ TOC did not unmarshal in pyinstxtractor"
    else:
        pyc = enc = 0
        for _root, _dirs, files in os.walk(folder):
            for name in files:
                if "pyz_extracted" in _root.lower():
                    pyc += name.endswith(".pyc")
                    enc += name.endswith(".encrypted")
        status["pyz_extracted"] = pyc + enc > 0
        status["pyz_files"] = {"pyc": pyc, "encrypted": enc}
    try:
        status["extracted_folder"] = str(folder.relative_to(case))
    except ValueError:
        status["extracted_folder"] = folder.name
    return folder


def _decompile(tools: Dict[str, str], work: Path, name: str, pyc: bytes, status: Dict[str, Any],
               deadline: float) -> Optional[bytes]:
    """pycdc (and pycdas when partial) on one entry .pyc. Returns the .py bytes or None. Output is never printed."""
    record: Dict[str, Any] = {"pyc": name}
    status.setdefault("decompiled", []).append(record)
    if not tools.get("pycdc") and not tools.get("pycdas"):
        record["pycdc"] = "missing"
        return None
    remaining = deadline - time.monotonic()
    if remaining < 5:
        record["pycdc"] = "skipped: tool time budget used"
        return None
    path = work / name
    path.write_bytes(pyc)
    code, stdout, error = (_run([tools["pycdc"], str(path.resolve())], work, min(PYCDC_SECONDS, remaining))
                           if tools.get("pycdc") else (None, b"", "pycdc missing"))
    text = stdout.decode("utf-8", "replace")
    partial = any(marker in text for marker in PARTIAL)
    source: Optional[bytes] = None
    if code is not None and text.strip():
        source = stdout
        (work / (Path(name).stem + ".py")).write_bytes(stdout)
        record["pycdc"] = "partial" if (partial or code != 0) else "ok"
        record["py_bytes"] = len(stdout)
        record["py_lines"] = text.count("\n")
    else:
        record["pycdc"] = "failed: " + (error.strip().splitlines()[-1][:160] if error.strip() else "exit {0}, no output".format(code))
    if record["pycdc"] != "ok" and tools.get("pycdas") and deadline - time.monotonic() > 5:
        code2, asm, error2 = _run([tools["pycdas"], str(path.resolve())], work, min(PYCDC_SECONDS, deadline - time.monotonic()))
        if asm.strip():
            (work / (Path(name).stem + ".pycdas.txt")).write_bytes(asm)
            record["pycdas"] = "saved {0} ({1} bytes)".format(Path(name).stem + ".pycdas.txt", len(asm))
            # pycdc could not finish: rebuild the statements from the disassembly and keep both
            from engine.lang import pydas

            rebuilt = pydas.reconstruct(asm.decode("utf-8", "replace"))
            if rebuilt:
                merged = ((text.rstrip() + "\n\n# ===== pycdc stopped here; statements rebuilt from the pycdas disassembly =====\n")
                          if text.strip() else "") + rebuilt
                source = merged.encode("utf-8")
                (work / (Path(name).stem + ".merged.py")).write_bytes(source)
                record["rebuilt"] = "{0} ({1} lines from the disassembly)".format(Path(name).stem + ".merged.py", rebuilt.count("\n"))
        else:
            record["pycdas"] = "failed: " + (error2.strip()[-160:] or "exit {0}".format(code2))
    return source


_ARMOR_NAME = re.compile(r"(^|[/\\])(pyarmor_runtime\w*|pytransform\w*)([/\\.]|$)", re.I)


def _pyarmor(data: bytes, case: Path, work: Optional[Path], extracted: Optional[Path], entries: List[Dict[str, Any]],
             module_names: List[str], entry_blobs: List[Tuple[str, bytes, bytes, Optional[bytes]]], tools: Dict[str, str],
             status: Dict[str, Any], out: Dict[str, Any], result: LangResult, deadline: float,
             pyz_info: Optional[List[Dict[str, Any]]] = None, pyc_header: bytes = b"") -> None:
    """PyArmor inside the bundle: unpack it with engine.lang.pyarmor (1shot, static) and prefer its sources as children."""
    try:
        from engine.lang import pyarmor
    except Exception:
        pyarmor = None      # type: ignore
    is_armored = (lambda blob: pyarmor.armored(blob)) if pyarmor else (
        lambda blob: b"__pyarmor__" in blob or b"pyarmor_runtime" in blob or b"__pyarmor_enter_" in blob)
    runtimes = [e for e in entries if _ARMOR_NAME.search(e["name"])]
    armored_entries = [item for item in entry_blobs if is_armored(item[1])]
    armored_modules = [name for name in module_names if re.match(r"^(pyarmor_runtime\w*|pytransform)(\.|$)", name)]
    if not (runtimes or armored_entries or armored_modules):
        return
    info: Dict[str, Any] = {"armored_entry_scripts": [item[0] for item in armored_entries],
                            "runtime_files": [e["name"] for e in runtimes][:20], "runtime_modules": armored_modules[:20]}
    out["pyarmor"] = info
    result.findings.append(StaticFinding("obfuscation", "PyArmor-protected Python ({0} armored entry script(s), runtime: {1})".format(
        len(armored_entries), ", ".join(info["runtime_files"][:2] or armored_modules[:2]) or "not bundled"), 5,
        "CArchive entries"))
    if pyarmor is None or work is None or not tools.get("enabled"):
        info["status"] = "not unpacked: " + ("engine.lang.pyarmor missing" if pyarmor is None else "no work folder / tools disabled")
        return
    # analyst procedure: pyinstxtractor ran first (never give 1shot the exe); the armored entry .pyc, the armored PYZ
    # modules and the matching pyarmor_runtime go into one dedicated folder; 1shot runs on it with -r <runtime>
    folder = case / "lang" / "pyarmor_in"
    runtime_path: Optional[Path] = None
    headers: List[str] = []
    try:
        if folder.exists():
            shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True, exist_ok=True)
        for name, code, pyc, _src in armored_entries:
            (folder / name).write_bytes(pyc)
            headers.append(pyarmor.armor_header(code))
        binaries = [e for e in runtimes if re.search(r"pyarmor_runtime\.(pyd|so|dylib)$", e["name"], re.I)] or runtimes
        for index, entry in enumerate(binaries[:6]):
            blob = _entry_bytes(data, entry)
            if not blob:
                continue
            pieces = [re.sub(r"[^A-Za-z0-9._-]", "_", piece) for piece in re.split(r"[/\\]", entry["name"]) if piece]
            leaf = pieces[-1] if pieces else "runtime{0}".format(index)
            parent = next((piece for piece in reversed(pieces[:-1]) if piece.lower().startswith("pyarmor_runtime")), "")
            path = folder / parent / leaf if parent else folder / leaf
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
            if runtime_path is None and re.search(r"\.(pyd|so|dylib)$", leaf, re.I):
                runtime_path = path
    except OSError as exc:
        info["status"] = "not unpacked: {0}".format(exc)
        return
    # the author's own modules sit in the PYZ, armored too: written from the PYZ ourselves (zlib-inflated data, a pyc
    # header in front), whatever pyinstxtractor did (it skips the PYZ when the bundle's Python differs from the engine's)
    written = _pyz_armored(data, pyz_info or [], pyc_header, is_armored, folder, deadline, headers)
    info["armored_pyz_modules"] = written
    if written:
        info["pyz_modules_from"] = "engine (own PYZ reader)"
    elif extracted is not None:
        # e.g. an encrypted PYZ that pyinstxtractor decrypted: copy armored .pyc/.py out of its tree, renaming the
        # folders 1shot skips (__pycache__, site-packages, any folder holding .no1shot)
        copied = _copy_armored(extracted, folder / "extracted", is_armored, headers)
        info["armored_files_copied"] = copied
    info["runtime_path"] = str(runtime_path.relative_to(case)) if runtime_path is not None else "not bundled"
    kinds = sorted({h for h in headers if h})
    info["armor_headers"] = kinds[:6]
    target = case / "lang" / "pyarmor" / "out"
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)
    if kinds and all(kind == "PYARMOR" for kind in kinds):
        unpacked: Dict[str, Any] = {"status": "unsupported", "sources": [], "disassembly": [], "bcc_functions": 0, "runtime": "",
                                    "note": "limitation: PYARMOR header = Pyarmor 7 or older; 1shot supports 8.0 - 9.2.x"}
    else:
        timeout = int(max(30, min(240, deadline - time.monotonic() + 120)))
        unpacked = pyarmor.unpack_folder(folder, target, timeout=timeout, runtime=runtime_path)
    info["first_pass"] = unpacked.get("status")
    if unpacked.get("status") == "nothing decrypted" and any(src for _n, _c, _p, src in armored_entries):
        # retry on pycdc's .py of the outer stub, next to the runtime
        retry = work / "pyarmor_retry"
        try:
            retry.mkdir(parents=True, exist_ok=True)
            for name, _code, _pyc, src in armored_entries:
                if src:
                    (retry / (name[:-4] + ".py")).write_bytes(src)
            target = case / "lang" / "pyarmor" / "out_retry"
            unpacked = pyarmor.unpack_folder(retry, target, timeout=timeout, runtime=runtime_path)
            info["retry_on_pycdc_source"] = unpacked.get("status")
        except OSError as exc:
            info["retry_on_pycdc_source"] = "failed: {0}".format(exc)
    info.update(status=unpacked.get("status"), note=unpacked.get("note", ""), sources=len(unpacked.get("sources") or []),
                disassembly=len(unpacked.get("disassembly") or []), runtime_used="-r " + info["runtime_path"] if unpacked.get("runtime") else "",
                bcc_functions=unpacked.get("bcc_functions", 0))
    if unpacked.get("status") == "unsupported":
        result.lines.append("PyArmor 7 or older (PYARMOR header): not supported by 1shot (8.0 - 9.2.x only); armored code "
                            "left encrypted - a limitation, not a failure")
    if unpacked.get("bcc_functions"):
        # limitation, never inferred behaviour: these bodies are native code inside the armored data
        text = ("PyArmor BCC mode: {0} function(s) compiled to native code; their bodies are not recovered statically "
                "(only their names and string constants). Unresolved: no behaviour is inferred for them.").format(unpacked["bcc_functions"])
        result.lines.append(text)
        result.findings.append(StaticFinding("info", text, 0, "lang\\pyarmor\\out (*.1shot.das)"))
    merge = getattr(pyarmor, "merged_source", None)
    sources: List[Tuple[str, bytes]] = []
    modules: List[Tuple[str, bytes]] = []
    used = {name.lower() for name, _b in result.children}
    outputs = list(unpacked.get("disassembly") or [])
    das_stems = {path_text[:-len(".das")] for path_text in outputs}
    outputs += [path_text for path_text in unpacked.get("sources") or [] if path_text[:-len(".cdc.py")] not in das_stems]
    for path_text in outputs:
        path = Path(path_text)
        try:
            blob = merge(path) if merge else path.read_bytes()[:MAX_INFLATE]
            relative = path.relative_to(target)
        except (OSError, ValueError):
            continue
        if not blob:
            continue
        if len(relative.parts) > 1 or relative.parts[0].lower().endswith("_extracted"):
            # a PYZ module (or anything below the top folder): one combined child, the pipeline keeps few children
            module = ".".join(relative.parts[1:] if relative.parts[0].lower().endswith(".pyz_extracted") else relative.parts)
            modules.append((re.sub(r"\.pyc?\.1shot\.(cdc\.py|das)$", "", module), blob))
            continue
        name = re.sub(r"\.1shot\.das$", ".1shot.py", re.sub(r"[^A-Za-z0-9._-]", "_", path.name)[:100])
        while name.lower() in used:
            name = "_" + name
        used.add(name.lower())
        sources.append((name, blob))
    if modules:
        header = "# PyArmor-protected PYZ modules of this bundle, decrypted statically by 1shot ({0} module(s)). Sample content: data.\n".format(len(modules))
        parts = [header.encode("utf-8")]
        size = len(parts[0])
        for module, blob in sorted(modules):
            chunk = "\n# ===== module {0} =====\n".format(module).encode("utf-8") + blob + b"\n"
            if size + len(chunk) > MAX_COMBINED:
                parts.append(b"\n# ... further modules left out (size cap)\n")
                break
            parts.append(chunk)
            size += len(chunk)
        name = "pyz_modules.1shot.py"
        while name.lower() in used:
            name = "_" + name
        sources.append((name, b"".join(parts)))
        info["pyz_modules_decrypted"] = len(modules)
    if sources:
        armored_children = set()
        for name, _code, _pyc, src in armored_entries:
            armored_children.add(name.lower())
            armored_children.add((name[:-4] + ".py").lower())
        result.children[:] = [(n, b) for n, b in result.children if n.lower() not in armored_children] + sources
        info["children"] = [name for name, _b in sources]
        result.lines.append("PyArmor unpacked statically (1shot): {0} entry source(s), {1} PYZ module(s), {2} disassembly file(s)".format(
            len(sources) - (1 if modules else 0), len(modules), info["disassembly"]))
    else:
        result.lines.append("PyArmor-protected; 1shot: {0}".format(info["status"]))


def _pyz_armored(data: bytes, pyz_info: List[Dict[str, Any]], header: bytes, is_armored: Any, folder: Path,
                 deadline: float, headers: Optional[List[str]] = None) -> int:
    """Write the PyArmor-protected PYZ modules as .pyc files under ``folder\\<pyz>_extracted`` (where pyinstxtractor
    would put them). Each entry is only zlib-inflated and given a pyc header: nothing is unmarshalled or loaded."""
    if not header:
        return 0
    written = 0
    for pyz in pyz_info:
        if pyz.get("encrypted"):
            continue
        sub = folder / (re.sub(r"[^A-Za-z0-9._-]", "_", str(pyz.get("name") or "PYZ-00.pyz"))[:80] + "_extracted")
        for name, is_package, offset, length in pyz.get("module_table") or ():
            if written >= MAX_PYZ_ARMORED or time.monotonic() > deadline + 60:
                return written
            if not (0 < length <= MAX_INFLATE) or offset < 0 or offset + length > len(data):
                continue
            if re.match(r"^(pyarmor_runtime\w*|pytransform)(\.|$)", name):
                continue
            try:
                blob = zlib.decompressobj().decompress(data[offset:offset + length], MAX_INFLATE)
            except zlib.error:
                continue
            if not is_armored(blob):
                continue
            if headers is not None and len(headers) < 2000:
                from engine.lang import pyarmor
                headers.append(pyarmor.armor_header(blob))
            parts = [re.sub(r"[^A-Za-z0-9_-]", "_", part)[:80] or "_" for part in name.split(".")][:16]
            relative = Path(*parts, "__init__.pyc") if is_package == 1 else Path(*parts[:-1], parts[-1] + ".pyc")
            try:
                (sub / relative).parent.mkdir(parents=True, exist_ok=True)
                (sub / relative).write_bytes(header + blob)
            except OSError:
                continue
            written += 1
    return written


_SKIPPED_BY_1SHOT = {"__pycache__": "_pycache_", "site-packages": "site_packages"}


def _copy_armored(source: Path, folder: Path, is_armored: Any, headers: List[str], limit: int = MAX_PYZ_ARMORED) -> int:
    """Copy the armored .pyc / .py files of an extraction tree into ``folder``, keeping the layout but renaming the
    folders 1shot skips (``__pycache__``, ``site-packages``, a folder holding ``.no1shot``). Links are not followed."""
    from engine.lang import pyarmor

    copied = 0
    for root, dirs, files in os.walk(source, followlinks=False):
        if copied >= limit:
            break
        here = Path(root)
        relative = here.relative_to(source)
        skipped = ".no1shot" in files
        parts = [(_SKIPPED_BY_1SHOT.get(part.lower(), part) + ("_no1shot" if skipped and index == len(relative.parts) - 1 else ""))
                 for index, part in enumerate(relative.parts)]
        if skipped and not relative.parts:
            parts = ["root_no1shot"]
        for name in files:
            if copied >= limit or not name.lower().endswith((".pyc", ".py")) or _ARMOR_NAME.search(name):
                continue
            path = here / name
            try:
                if path.is_symlink() or path.stat().st_size > MAX_INFLATE:
                    continue
                blob = path.read_bytes()
                if not is_armored(blob):
                    continue
                target = folder.joinpath(*parts, name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(blob)
            except OSError:
                continue
            headers.append(pyarmor.armor_header(blob))
            copied += 1
    return copied


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    deadline = time.monotonic() + SECONDS
    data = data[:MAX_DATA]
    cookie = _cookie(data)
    if cookie is None:
        return None
    result = LangResult("pyinstaller")
    notes: List[str] = []
    entries = _toc(data, cookie)
    version = _py_version(int(cookie.get("pyvers") or 0))
    out: Dict[str, Any] = {"cookie": cookie, "python": "{0}.{1}".format(*version) if version else "unknown",
                           "entries": len(entries), "notes": notes}
    by_type: Dict[str, int] = {}
    for entry in entries:
        by_type[entry["type"]] = by_type.get(entry["type"], 0) + 1
    out["types"] = {TYPES.get(k, k): v for k, v in sorted(by_type.items())}

    pyz_info = [_pyz(data, entry, notes) for entry in entries if entry["type"] == "z"][:4]
    module_names = [name for info in pyz_info for name in info.get("module_names", [])]
    out["pyz"] = [{k: v for k, v in info.items() if k not in ("module_names", "module_table")} for info in pyz_info]
    out["pyz_top_modules"] = _top_modules(module_names)[:800]
    if any(info.get("encrypted") for info in pyz_info):
        key = _crypto_key(data, entries)
        out["pyz_encrypted"] = {"cipher": "AES-128 (--key: pycryptodome CFB before 4.0, tinyaes CTR 4.x-5.x; removed in 6.0)", "key": key or "not found in the archive"}
    binaries = [e["name"] for e in entries if e["type"] in "bB"]
    out["binaries"] = binaries[:1500]
    out["data_files"] = [e["name"] for e in entries if e["type"] in "xZ"][:500]
    out["options"] = [e["name"] for e in entries if e["type"] == "o"][:50]

    pyz_magic = bytes.fromhex(pyz_info[0]["pyc_magic"]) if pyz_info and pyz_info[0].get("pyc_magic") else None
    header, header_source = _pyc_header(version, pyz_magic)
    scripts = [e for e in entries if e["type"] == "s"]
    user_scripts = [e for e in scripts if not re.match(r"^(pyiboot\d+_|pyi_rth_|pyimod\d+_)", e["name"])]
    out["entry_scripts"] = [e["name"] for e in user_scripts]
    out["bootstrap_scripts"] = [e["name"] for e in scripts if e not in user_scripts]
    out["pyc_header_from"] = header_source
    strings: List[str] = []
    used = set()
    tools = _tools()
    status: Dict[str, Any] = {name: ("found" if tools[name] else "missing") for name in ("pyinstxtractor", "pycdc", "pycdas")}
    out["tools"] = status
    work: Optional[Path] = None
    extracted: Optional[Path] = None
    entry_blobs: List[Tuple[str, bytes, bytes, Optional[bytes]]] = []     # (child name, code bytes, pyc, source)
    tools_deadline = time.monotonic() + TOOLS_BUDGET
    if not tools["enabled"]:
        status["note"] = "external tools disabled (config lang.external_tools = false)"
    elif tools["pyinstxtractor"] or tools["pycdc"]:
        try:
            work = case / "lang" / "pyinstaller"
            if work.exists():
                shutil.rmtree(work, ignore_errors=True)
            work.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            status["note"] = "work folder not created: {0}".format(exc)
            work = None
    if work is not None and tools["pyinstxtractor"]:
        extracted = _extractor(tools["pyinstxtractor"], data, case, work, entries, status)
    for entry in user_scripts[:MAX_CHILDREN]:
        if time.monotonic() > deadline:
            notes.append("time budget reached")
            break
        blob = _entry_bytes(data, entry)
        if blob is None:
            notes.append("entry {0!r} did not inflate".format(entry["name"][:80]))
            continue
        if blob[2:4] == b"\r\n" and blob[:1] != b"\xe3":          # already has a pyc header (old PyInstaller)
            pyc = blob
        else:
            pyc = header + blob
        base = re.sub(r"[^A-Za-z0-9._-]", "_", entry["name"].split("/")[-1].split("\\")[-1])[:80] or "script"
        name = base + ".pyc"
        while name.lower() in used:
            name = "_" + name
        used.add(name.lower())
        strings.extend(_marshal_strings(blob))
        entry_rec = {"name": entry["name"], "pyc": name, "pyc_bytes": len(pyc), "pyc_sha256": hashlib.sha256(pyc).hexdigest()}
        source = _decompile(tools, work, name, pyc, status, tools_deadline) if work is not None and tools["enabled"] else None
        entry_blobs.append((name, blob, pyc, source))
        if source:
            py_name = name[:-4] + ".py"
            result.children.append((py_name, source))
            entry_rec.update(child=py_name, py_bytes=len(source), py_sha256=hashlib.sha256(source).hexdigest(),
                             decompiled=status["decompiled"][-1].get("pycdc"))
        else:
            result.children.append((name, pyc))
            entry_rec["child"] = name
        out.setdefault("children", []).append(entry_rec)
    result.strings = strings[:5000]
    _pyarmor(data, case, work, extracted, entries, module_names, entry_blobs, tools, status, out, result, tools_deadline,
             pyz_info, header)

    # findings
    libs = set(out["pyz_top_modules"]) | set(module_names) | {re.sub(r"\.(pyd|dll)$", "", b, flags=re.I).replace("\\", ".").replace("/", ".")
                                                              for b in binaries}
    hits: List[Tuple[str, int]] = []
    for pattern, label, weight in SUSPICIOUS_MODULES:
        if any(re.search(pattern, name) for name in libs):
            hits.append((label, weight))
    string_text = "\n".join(strings)
    for pattern, label, weight in SUSPICIOUS_STRINGS:
        if re.search(pattern, string_text, re.I):
            hits.append(("entry script: " + label, weight))
    out["indicators"] = [label for label, _w in hits]
    if hits:
        weight = min(10, sum(w for _l, w in hits))
        result.findings.append(StaticFinding("pyinstaller_bundle", "PyInstaller bundle: " + "; ".join(l for l, _w in hits[:6]),
                                             weight, "CArchive @0x{0:x}".format(cookie["package_start"])))
    result.facts = out
    result.lines.insert(0, "PyInstaller CArchive ({0} cookie), Python {1}{2}: {3} entries, {4} PYZ module(s), {5} binaries".format(
        cookie["layout"], out["python"], " ({0})".format(cookie["python_dll"]) if cookie.get("python_dll") else "",
        len(entries), len(module_names), len(binaries)))
    if user_scripts:
        result.lines.append("entry script(s): " + ", ".join(e["name"] for e in user_scripts[:6]))
    if out.get("pyz_encrypted"):
        result.lines.append("PYZ is AES-encrypted (key: {0})".format(out["pyz_encrypted"]["key"]))
    result.lines.extend(notes[:3])
    decompiled = [c for c in out.get("children", []) if c.get("py_bytes")]
    if decompiled:
        result.lines.append("pycdc decompiled {0} entry script(s): {1}".format(len(decompiled), ", ".join(
            "{0} ({1})".format(c["child"], c.get("decompiled")) for c in decompiled[:4])))
    if status.get("pyinstxtractor") not in ("found", "missing"):
        result.lines.append("pyinstxtractor: {0}{1}".format(status.get("pyinstxtractor"),
                                                            "; " + status["pyz_note"] if status.get("pyz_note") else ""))
    if decompiled:
        result.next_step = ("Read the decompiled entry script child(ren) ({0}; triaged as Python scripts); where pycdc was "
                            "partial, use the .pycdas.txt disassembly in lang\\pyinstaller\\. Then only the PYZ modules it "
                            "imports that are not third-party libraries.").format(", ".join(c["child"] for c in decompiled[:3]))
    else:
        result.next_step = ("Decompile the entry script child(ren) first ({0}) with pycdc (Python {1}; decompyle3 / uncompyle6 "
                        "for <= 3.8), statically, then only the PYZ modules it imports that are not third-party libraries. "
                        "The bundled binaries list shows the libraries used.").format(
        ", ".join(name for name, _b in result.children[:3]) or "none found", out["python"])
    if out.get("pyz_encrypted"):
        result.next_step += " The PYZ is encrypted: decrypt its entries offline with the recorded key (IV = the first 16 bytes of each entry), then zlib-inflate."
    return result
