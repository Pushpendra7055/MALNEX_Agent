"""Minimal, bounded PE / ELF reader shared by the engine.lang modules (stdlib only, never raises).

Only what the toolchain steps need: sections / load segments, VA -> file offset, PE header fields, data directories and
the RCDATA resources. Malformed headers give an Image with ``kind == ""`` and empty tables.
"""

from __future__ import annotations

import re
import struct
from typing import Dict, List, Optional, Tuple

MAX_SECTIONS = 96
MAX_RESOURCES = 4096

_USER_DIR = re.compile(r"(?i)((?:[A-Z]:)?[\\/]+(?:Users|Documents and Settings|home)[\\/]+)([^\\/]+)")


def elide_user(path: str) -> Tuple[str, bool]:
    """Replace the user-folder name in a Windows or Unix path with <user>; returns (path, had_user_folder)."""
    new, count = _USER_DIR.subn(lambda m: m.group(1) + "<user>", path)
    if path.startswith("/root/"):
        return path, True
    return new, count > 0


def printable(blob: bytes) -> bool:
    return bool(blob) and all(32 <= c < 127 for c in blob)


def cstring(data: bytes, off: int, limit: int = 512) -> bytes:
    if off < 0 or off >= len(data):
        return b""
    end = data.find(b"\x00", off, off + limit)
    return data[off:end] if end >= 0 else data[off:off + limit]


class Image:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.kind = ""
        self.is64 = False
        self.big_endian = False
        self.image_base = 0
        self.e_lfanew = 0
        self.timestamp = 0
        self.linker = (0, 0)
        self.sections: List[Dict[str, int]] = []     # name(str), va (RVA for PE), vsize, off, rsize
        self.segments: List[Tuple[int, int, int, int]] = []   # ELF PT_LOAD: vaddr, memsz, offset, filesz
        self.data_dirs: List[Tuple[int, int]] = []
        try:
            if data[:2] == b"MZ":
                self._pe()
            elif data[:4] == b"\x7fELF":
                self._elf()
        except (struct.error, IndexError, ValueError):
            self.kind = self.kind if self.sections or self.segments else ""

    # ---- PE ---------------------------------------------------------------------------------------------------
    def _pe(self) -> None:
        d = self.data
        lfanew = struct.unpack_from("<I", d, 0x3C)[0]
        if lfanew <= 0 or lfanew + 24 > len(d) or d[lfanew:lfanew + 4] != b"PE\x00\x00":
            return
        self.e_lfanew = lfanew
        nsec, self.timestamp = struct.unpack_from("<H4xI", d, lfanew + 6)
        opt_size = struct.unpack_from("<H", d, lfanew + 20)[0]
        opt = lfanew + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        self.is64 = magic == 0x20B
        self.linker = (d[opt + 2], d[opt + 3])
        if self.is64:
            self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
            ndir_off = opt + 108
        else:
            self.image_base = struct.unpack_from("<I", d, opt + 28)[0]
            ndir_off = opt + 92
        ndirs = min(16, struct.unpack_from("<I", d, ndir_off)[0])
        for i in range(ndirs):
            self.data_dirs.append(struct.unpack_from("<II", d, ndir_off + 4 + 8 * i))
        sec = opt + opt_size
        for i in range(min(nsec, MAX_SECTIONS)):
            base = sec + 40 * i
            if base + 40 > len(d):
                break
            name = d[base:base + 8].split(b"\x00")[0].decode("latin-1")
            vsize, va, rsize, off = struct.unpack_from("<IIII", d, base + 8)
            self.sections.append({"name": name, "va": va, "vsize": vsize, "off": off, "rsize": rsize})
        self.kind = "pe"

    def rva_to_off(self, rva: int) -> int:
        for s in self.sections:
            size = max(s["vsize"], s["rsize"])
            if s["va"] <= rva < s["va"] + size:
                delta = rva - s["va"]
                return s["off"] + delta if delta < s["rsize"] else -1
        if self.kind == "pe" and self.sections and rva < self.sections[0]["va"]:
            return rva
        return -1

    def data_dir(self, index: int) -> Tuple[int, int]:
        return self.data_dirs[index] if index < len(self.data_dirs) else (0, 0)

    # ---- ELF --------------------------------------------------------------------------------------------------
    def _elf(self) -> None:
        d = self.data
        self.is64 = d[4] == 2
        self.big_endian = d[5] == 2
        e = ">" if self.big_endian else "<"
        if self.is64:
            phoff, shoff = struct.unpack_from(e + "QQ", d, 0x20)
            phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(e + "HHHHH", d, 0x36)
        else:
            phoff, shoff = struct.unpack_from(e + "II", d, 0x1C)
            phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(e + "HHHHH", d, 0x2A)
        for i in range(min(phnum, 64)):
            p = phoff + i * phentsize
            if self.is64:
                ptype, _fl, off, vaddr, _pa, filesz, memsz = struct.unpack_from(e + "IIQQQQQ", d, p)
            else:
                ptype, off, vaddr, _pa, filesz, memsz = struct.unpack_from(e + "IIIIII", d, p)
            if ptype == 1:
                self.segments.append((vaddr, memsz, off, filesz))
        raw = []
        for i in range(min(shnum, 256)):
            p = shoff + i * shentsize
            if self.is64:
                name, _t, _f, addr, off, size = struct.unpack_from(e + "IIQQQQ", d, p)
            else:
                name, _t, _f, addr, off, size = struct.unpack_from(e + "IIIIII", d, p)
            raw.append((name, addr, off, size))
        if 0 <= shstrndx < len(raw):
            stroff = raw[shstrndx][2]
            for name, addr, off, size in raw:
                self.sections.append({"name": cstring(d, stroff + name, 64).decode("latin-1"), "va": addr,
                                      "vsize": size, "off": off, "rsize": size})
        self.kind = "elf"

    # ---- common -----------------------------------------------------------------------------------------------
    def va_to_off(self, va: int) -> int:
        if self.kind == "pe":
            return self.rva_to_off(va - self.image_base) if va >= self.image_base else -1
        for vaddr, memsz, off, filesz in self.segments:
            if vaddr <= va < vaddr + memsz:
                delta = va - vaddr
                return off + delta if delta < filesz else -1
        return -1

    def section(self, name: str) -> Optional[Dict[str, int]]:
        return next((s for s in self.sections if s["name"] == name), None)

    def section_of(self, off: int) -> str:
        for s in self.sections:
            if s["off"] <= off < s["off"] + s["rsize"]:
                return s["name"]
        return ""

    def rcdata(self) -> List[Tuple[str, int, int]]:
        """(name, file offset, size) of every RT_RCDATA resource; bounded walk."""
        out: List[Tuple[str, int, int]] = []
        if self.kind != "pe":
            return out
        rva, _size = self.data_dir(2)
        base = self.rva_to_off(rva) if rva else -1
        if base < 0:
            return out
        d = self.data
        seen = set()

        def entries(off: int):
            if off in seen or off < 0 or off + 16 > len(d):
                return []
            seen.add(off)
            named, ids = struct.unpack_from("<HH", d, off + 12)
            result = []
            for i in range(min(named + ids, 1024)):
                e = off + 16 + 8 * i
                if e + 8 > len(d):
                    break
                result.append(struct.unpack_from("<II", d, e))
            return result

        def name_of(value: int) -> str:
            if value & 0x80000000:
                p = base + (value & 0x7FFFFFFF)
                if 0 <= p < len(d) - 2:
                    n = struct.unpack_from("<H", d, p)[0]
                    return d[p + 2:p + 2 + 2 * min(n, 128)].decode("utf-16-le", "replace")
                return "?"
            return "#{0}".format(value)

        try:
            for tid, toff in entries(base):
                if tid != 10 or not toff & 0x80000000:
                    continue
                for nid, noff in entries(base + (toff & 0x7FFFFFFF)):
                    name = name_of(nid)
                    targets = entries(base + (noff & 0x7FFFFFFF)) if noff & 0x80000000 else [(0, noff)]
                    for _lang, loff in targets[:16]:
                        if loff & 0x80000000:
                            continue
                        p = base + loff
                        if p + 16 > len(d):
                            continue
                        drva, dsize = struct.unpack_from("<II", d, p)
                        doff = self.rva_to_off(drva)
                        if doff >= 0 and dsize:
                            out.append((name, doff, min(dsize, len(d) - doff)))
                        if len(out) >= MAX_RESOURCES:
                            return out
        except (struct.error, IndexError):
            pass
        return out


def suffix_strings(data: bytes, suffix: bytes, chars: frozenset, back: int = 300, limit: int = 200000):
    """Every '<chars>{1,back}<suffix>' string not followed by a word character: find the suffix, walk back over
    ``chars`` (linear, no regex backtracking). Yields latin-1 text."""
    pos, n = 0, 0
    while n < limit:
        pos = data.find(suffix, pos)
        if pos < 0:
            return
        end = pos + len(suffix)
        pos = end
        if end < len(data) and (48 <= data[end] <= 57 or 65 <= data[end] <= 90 or 97 <= data[end] <= 122
                                or data[end] == 95):
            continue
        start = end - len(suffix)
        floor = max(0, start - back)
        while start > floor and data[start - 1] in chars:
            start -= 1
        if start < end - len(suffix):
            n += 1
            yield data[start:end].decode("latin-1")
