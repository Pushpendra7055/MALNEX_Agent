"""File-kind router (L0). Content decides; the file name only breaks ties between text formats."""

from __future__ import annotations

import io
import re
import struct
import zipfile
from pathlib import Path
from typing import Tuple, Union

MAX_READ = 64 * 1024 * 1024
SCRIPT_KINDS = frozenset({"powershell", "javascript", "jse", "vbscript", "vbe", "hta", "html", "batch", "wsf", "python"})
DOCUMENT_KINDS = frozenset({"ole", "ooxml", "rtf", "pdf", "msi"})
ARCHIVE_KINDS = frozenset({"zip", "7z", "rar", "cab", "iso", "img", "tar", "gzip"})
#: PE files with a recognised wrapper: the PE route handles them, the kind is a hint for it.
PE_KINDS = frozenset({"pe", "pyinstaller", "autoit", "inno", "nsis"})
_EXTENSION = {
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell", ".js": "javascript", ".jse": "jse",
    ".vbs": "vbscript", ".vbe": "vbe", ".hta": "hta", ".bat": "batch", ".cmd": "batch", ".wsf": "wsf",
    ".htm": "html", ".html": "html", ".py": "python", ".pyw": "python",
}


def decode_text(data: bytes) -> str:
    """Script text from UTF-8 / UTF-16 (with or without BOM) / ANSI bytes."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    head = data[:4096]
    if len(head) >= 8 and head[1::2].count(0) > 0.8 * len(head[1::2]) and head[::2].count(0) < 0.05 * len(head):
        return data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def looks_text(data: bytes) -> bool:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    head = decode_text(data[:65536])
    if not head.strip():
        return False
    bad = sum(1 for char in head if (ord(char) < 32 and char not in "\t\r\n\f\x1a") or char == "\ufffd"
              or 0x7F <= ord(char) < 0xA0)
    return bad <= 0.02 * len(head)


_MARKERS = {
    "python": (
        r"(?m)^\s*(?:import\s+[A-Za-z_][\w.]*(?:\s*,\s*[\w.]+)*\s*$|from\s+[\w.]+\s+import\s)",
        r"(?m)^\s*def\s+\w+\s*\([^)\r\n]*\)\s*(?:->\s*[^:\r\n]+)?:\s*$", r"(?m)^\s*if\s+__name__\s*==\s*['\"]__main__['\"]\s*:",
        r"(?m)^#!.*python", r"__pyarmor__|\bexec\s*\(\s*(?:base64|zlib|marshal|codecs|bytes\.fromhex)", r"\bself\.\w+\s*=|\bprint\s*\(f?['\"]"),
    "powershell": (
        r"\$[A-Za-z_][\w:]*\s*=", r"(?i)\b(?:New-Object|Invoke-\w+|Write-(?:Host|Output|Verbose)|Get-\w+|Set-\w+|"
        r"Start-Process|Import-Module|Add-\w+)\b", r"(?im)^\s*(?:param|function)\b[^\r\n]*[({]",
        r"(?i)\[(?:System\.)?[A-Za-z.]+\]::", r"(?i)\b(?:iex|-join|-f|-replace)\b", r"(?i)\[cmdletbinding"),
    "vbscript": (
        r"(?im)^\s*(?:Dim|Set|Option Explicit|On Error Resume Next|End (?:Sub|Function|If)|Private Sub|Sub)\b",
        r"(?i)\bCreateObject\s*\(", r"(?i)\bWScript\.(?:Echo|Quit|Sleep|Shell)",
        r"(?i)\b(?:MsgBox|Chr\(|StrReverse|ExecuteGlobal)", r"(?i)\bThen\b"),
    "javascript": (
        r"\b(?:var|let|const)\s+[\w$]+\s*=", r"\bfunction\s*[\w$]*\s*\([^)]{0,500}\)\s*\{", r"\bnew\s+ActiveXObject\b",
        r"\b(?:eval|unescape|atob)\s*\(", r"(?:===|!==|=>|\);\s*$)", r"\bString\.fromCharCode\b|\bdocument\.|\bWScript\."),
    "batch": (
        r"(?im)^\s*@?echo\s+(?:off|on)\b",
        r"(?im)^\s*(?:@?set|setlocal|goto|call|rem|if (?:not )?(?:exist|errorlevel|\")|for /)\b",
        r"%~?(?:dp)?[0-9]|%\w+%", r"(?im)^\s*:[A-Za-z_]\w*\s*$", r"(?i)\bcmd(?:\.exe)?\s+/c\b"),
}


def _text_kind(data: bytes, extension: str) -> Tuple[str, str]:
    text = re.sub(r"\s{200,}", "\n", decode_text(data[:512 * 1024]))
    if re.search(r"#@~\^[A-Za-z0-9+/]{6}==", text):
        hint = "jse" if extension in (".jse", ".js") or re.search(r"(?i)jscript\.encode", text) else "vbe"
        return hint, "Microsoft Script Encoder block"
    head = text[:8192].lower()
    if "<hta:application" in text.lower():
        return "hta", "HTML application"
    if re.search(r"^\s*(?:<\?[^>]*>\s*)*<(?:job|package)\b", head):
        return "wsf", "Windows Script File"
    if re.match(r"\s*(?:<!--[^>]*-->\s*)?<(?:!doctype html|html|head|body|script|svg)\b", head):
        if extension == ".hta":
            return "hta", "HTML run as an application (by extension)"
        return "html", "HTML"
    scores = {kind: sum(1 for pattern in patterns if re.search(pattern, text)) for kind, patterns in _MARKERS.items()}
    wanted = _EXTENSION.get(extension, "")
    wanted = {"jse": "javascript", "vbe": "vbscript"}.get(wanted, wanted)
    if re.match(r"(?i)\s*\"?(?:[a-z]:\\[^\"\r\n]*\\)?(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|"
                r"bitsadmin)(?:\.exe)?\"?\s", text) and wanted in ("", "batch"):
        return "batch", "command line"
    best = max(scores, key=lambda kind: (scores[kind], kind == wanted))
    if scores[best] >= 2 and (not wanted or best == wanted or scores[best] > scores.get(wanted, 0) + 1):
        return best, "{0} of {1} syntax markers".format(scores[best], len(_MARKERS[best]))
    if wanted:
        return wanted, "text, kind from the file name"
    if scores[best] == 1 and best in ("powershell", "vbscript") and len(text) < 4096:
        return best, "one syntax marker"
    return "text", "plain text"


def _pe_kind(data: bytes) -> Tuple[str, str]:
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data:
        return "pyinstaller", "PyInstaller archive cookie"
    if b"AU3!EA06" in data or b"AU3!EA05" in data:
        return "autoit", "compiled AutoIt script"
    if b"Inno Setup Setup Data (" in data:
        return "inno", "Inno Setup installer"
    if b"\xef\xbe\xad\xdeNullsoftInst" in data:
        return "nsis", "NSIS installer"
    return "pe", "PE image"


def _zip_kind(data: bytes) -> Tuple[str, str]:
    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()[:5000]
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError, struct.error):
        return "zip", "ZIP (damaged directory)"
    lowered = [name.lower() for name in names]
    if "[content_types].xml" in lowered and any(name.startswith(("word/", "xl/", "ppt/", "visio/")) for name in lowered):
        macro = any(name.endswith("vbaproject.bin") for name in lowered)
        return "ooxml", "Office Open XML" + (" with VBA project" if macro else "")
    if "meta-inf/manifest.mf" in lowered:
        return "zip", "Java archive"
    return "zip", "{0} member(s)".format(len(names))


def _ole_kind(data: bytes) -> Tuple[str, str]:
    try:
        import olefile

        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            if (ole.root.clsid or "").upper().startswith(("000C1084", "000C1086", "000C1082")):
                return "msi", "Windows Installer database"
            names = {"/".join(item).lower() for item in ole.listdir()}
    except Exception:  # olefile raises many types on damaged input
        return "ole", "OLE compound file (damaged)"
    if any(name.startswith("encryptedpackage") for name in names):
        return "ole", "encrypted Office document"
    return "ole", "OLE document" + (" with VBA project" if any("vba/dir" in name for name in names) else "")


def identify(source: Union[str, Path, bytes, bytearray], name: str = "") -> Tuple[str, str]:
    """``(kind, detail)``. ``name``: original file name (case copies are all called sample.bin)."""
    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
    else:
        path = Path(source)
        name = name or path.name
        with open(path, "rb") as handle:
            data = handle.read(MAX_READ)
    extension = Path(name.replace("\\", "/")).suffix.lower()
    if not data:
        return "empty", "empty file"
    if data[:2] == b"MZ" and len(data) >= 0x40:
        offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[offset:offset + 4] == b"PE\0\0":
            return _pe_kind(data)
    if data[:4] == b"\x7fELF":
        return "elf", "ELF binary"
    if data[:20] == bytes.fromhex("4c0000000114020000000000c000000000000046"):
        return "lnk", "Windows shortcut"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return _ole_kind(data)
    if data[:4].lower() == b"{\\rt":
        return "rtf", "Rich Text Format"
    if b"%PDF-" in data[:1024]:
        return "pdf", "PDF document"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return _zip_kind(data)
    for magic, kind in ((b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"MSCF\0\0\0\0", "cab"), (b"\x1f\x8b", "gzip")):
        if data.startswith(magic):
            return kind, kind + " archive"
    if data[0x8001:0x8006] == b"CD001":
        return "iso", "ISO 9660 image"
    if data[257:262] == b"ustar":
        return "tar", "tar archive"
    if data[510:512] == b"\x55\xaa" and (data[54:57] == b"FAT" or data[82:85] == b"FAT" or data[3:7] == b"NTFS"
                                          or extension in (".img", ".vhd")):
        return "img", "disk image"
    if data[:8] == b"vhdxfile" or data[-512:-504] == b"conectix":
        return "img", "virtual hard disk"
    if looks_text(data):
        return _text_kind(data, extension)
    if len(data) > 16 and data[2:4] == b"\r\n" and 3000 <= struct.unpack_from("<H", data, 0)[0] <= 3700:
        return "pyc", "compiled Python (.pyc, magic {0})".format(struct.unpack_from("<H", data, 0)[0])
    return "data", "unrecognised binary data"
