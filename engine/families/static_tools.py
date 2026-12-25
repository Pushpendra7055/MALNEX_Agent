"""Static helpers shared by the family-pack extractors. Reads bytes only: nothing is loaded or executed."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

MAX_SAMPLE = 256 * 1024 * 1024
MASK64 = (1 << 64) - 1


class NotThisFamily(Exception):
    """The structure this extractor needs is absent."""


class Image:
    """A PE by virtual address, with optional decoded overlays (`patch`) laid on top."""

    def __init__(self, data: bytes) -> None:
        import pefile

        self.data = data
        try:
            self.pe = pefile.PE(data=data, fast_load=True)
        except Exception as exc:
            raise NotThisFamily("not a readable PE: {0}".format(str(exc)[:120]))
        if self.pe.OPTIONAL_HEADER.Magic != 0x20B:
            raise NotThisFamily("not a 64-bit PE")
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sections = []
        for section in self.pe.sections:
            raw = data[section.PointerToRawData:section.PointerToRawData + section.SizeOfRawData]
            self.sections.append((section.Name, self.base + section.VirtualAddress,
                                  max(section.Misc_VirtualSize, len(raw)), raw,
                                  bool(section.Characteristics & 0x20000000)))
        self.patches: List[Tuple[int, bytes]] = []

    def patch(self, address: int, data: bytes) -> None:
        self.patches.append((address, data))

    def read(self, address: int, size: int) -> bytes:
        """`size` bytes at a virtual address, or fewer when the file does not hold them."""
        for start, data in self.patches:
            if start <= address < start + len(data):
                return data[address - start:address - start + size]
        for _name, start, _vsize, raw, _exec in self.sections:
            if start <= address < start + len(raw):
                return raw[address - start:address - start + size]
        return b""

    def section_of(self, address: int) -> Optional[Tuple[bytes, int, int, bytes, bool]]:
        for item in self.sections:
            if item[1] <= address < item[1] + item[2]:
                return item
        return None

    def code_regions(self) -> List[Tuple[int, bytes]]:
        return [(start, raw) for _n, start, _v, raw, execute in self.sections if execute] + list(self.patches)

    def find(self, pattern: "re.Pattern[bytes]") -> Iterator[Tuple[int, "re.Match[bytes]", bytes, int]]:
        """(address, match, region bytes, region start) for each hit in code."""
        for start, raw in self.code_regions():
            for match in pattern.finditer(raw):
                yield start + match.start(), match, raw, start


def i32(data: bytes) -> int:
    return struct.unpack("<i", data)[0]


def u32(data: bytes) -> int:
    return struct.unpack("<I", data)[0]


def u64(data: bytes) -> int:
    return struct.unpack("<Q", data)[0]


def entropy_text(data: bytes) -> Optional[str]:
    """ASCII or UTF-16LE text when every character is printable; None otherwise."""
    if not data:
        return None
    if len(data) >= 4 and len(data) % 2 == 0 and not any(data[1::2]):
        data = data[::2]
    data = data.rstrip(b"\0")
    if data and all(32 <= c < 127 or c in (9, 10, 13) for c in data):
        return data.decode("ascii")
    return None


# --- indicators -------------------------------------------------------------------------------------
_FILE_TLDS = {"exe", "dll", "sys", "dat", "bin", "tmp", "log", "txt", "json", "xml", "ini", "cmd", "bat", "ps1", "vbs",
              "zip", "msi", "mst", "crt", "part", "stamp", "rc", "rt", "iso", "img", "vhd", "vhdx", "lnk", "db", "local",
              "cpp", "rs", "pdb", "config", "sqlite", "js", "html", "php", "png", "jpg", "ico"}
_DOMAIN = re.compile(r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,18})$")
_URL = re.compile(r"(?i)\bhttps?://[^\s\"'<>|]{4,}")


def is_domain(text: str) -> bool:
    match = _DOMAIN.match(text)
    return bool(match) and match.group(1).lower() not in _FILE_TLDS


def classify(strings: List[str]) -> Dict[str, List[str]]:
    """Sort decoded strings into config fields. Order kept, duplicates dropped."""
    out: Dict[str, List[str]] = {key: [] for key in ("urls", "domains", "mutexes", "registry", "paths", "commands")}

    def add(key: str, value: str) -> None:
        if value not in out[key]:
            out[key].append(value)

    for text in strings:
        for url in _URL.findall(text):
            add("urls", url)
        if is_domain(text):
            add("domains", text)
        elif re.match(r"(?i)^(global|local)\\[^\\]+$", text):
            add("mutexes", text)
        elif re.match(r"(?i)^(software|system|hkey_|hklm|hkcu)\\", text):
            add("registry", text)
        elif re.search(r"(?i)\b(schtasks|powershell|cmd(\.exe)? /c|sc (create|start|query)|msiexec|reg add|rundll32)\b.*\s", text):
            add("commands", text)
        elif re.match(r"(?i)^(\\\\[.?]\\|[a-z]:\\|%[a-z]+%\\|\\[a-z0-9])", text):
            add("paths", text)
    return {key: value for key, value in out.items() if value}


# --- extractor entry point ---------------------------------------------------------------------------
class Output:
    """What an extractor hands to the router: config.json plus payload files in one folder."""

    def __init__(self, folder: Path, family: str) -> None:
        self.folder = folder
        self.result: Dict[str, Any] = {"family": family, "stage": "", "config": {}, "payloads": [], "notes": [], "complete": False}

    def note(self, text: str) -> None:
        self.result["notes"].append(text)

    def payload(self, name: str, data: bytes, kind: str, via: str) -> str:
        digest = hashlib.sha256(data).hexdigest()
        try:
            (self.folder / name).write_bytes(data)
        except OSError as exc:  # typically the host antivirus; the hash and the decoded config are still reported
            self.note("payload {0} could not be written: {1}".format(name, exc.strerror or type(exc).__name__))
        self.result["payloads"].append({"file": name, "sha256": digest, "size": len(data), "kind": kind, "via": via})
        return digest


def main(family: str, extract: Callable[[bytes, Output], None]) -> int:
    """Exit codes: 0 extracted (maybe partly, see `complete`), 3 not this family, 1 failed."""
    parser = argparse.ArgumentParser(description="{0}: static config extractor".format(family))
    parser.add_argument("--sample", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    sample, folder = Path(args.sample), Path(args.out)
    folder.mkdir(parents=True, exist_ok=True)
    output, code = Output(folder, family), 0
    try:
        if sample.stat().st_size > MAX_SAMPLE:
            raise NotThisFamily("file is larger than {0} bytes".format(MAX_SAMPLE))
        extract(sample.read_bytes(), output)
    except NotThisFamily as exc:
        output.note("not this family: {0}".format(exc))
        code = 3
    except Exception as exc:
        output.note("extractor failed: {0}: {1}".format(type(exc).__name__, str(exc)[:200]))
        code = 1
    (folder / "config.json").write_text(json.dumps(output.result, indent=2, ensure_ascii=False), encoding="utf-8")
    sys.stdout.write("{0}: stage={1} complete={2} payloads={3}\n".format(
        family, output.result["stage"] or "-", output.result["complete"], len(output.result["payloads"])))
    return code