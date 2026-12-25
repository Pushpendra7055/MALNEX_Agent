"""Archive and disk-image members as bytes, with hard limits (zip bombs) and no file names used as paths.

7z / rar / cab / img members are read through ``7z.exe e -so`` (one member to stdout): 7-Zip never writes a file.
"""

from __future__ import annotations

import io
import os
import re
import struct
import subprocess
import tarfile
import tempfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

from engine.config import load_config
from engine.toolpaths import SETUP_HINT

SEVEN_ZIP = Path(load_config()["tools"]["seven_zip"] or "7z.exe-not-found")
MAX_MEMBERS = 400            # listed
MAX_EXTRACTED = 80
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_RATIO = 1000             # above 1 MiB output
SEVEN_ZIP_TIMEOUT = 30.0
TIME_BUDGET = 60.0
#: Samples are commonly shared in archives with this password.
PASSWORDS = (b"infected",)


@dataclass
class Member:
    name: str
    size: int
    data: Optional[bytes] = None     # None: listed only (``why`` says so)
    why: str = ""


@dataclass
class Listing:
    members: List[Member] = field(default_factory=list)
    encrypted: bool = False          # at least one member needs a password we do not have
    notes: List[str] = field(default_factory=list)


class _Budget:
    def __init__(self) -> None:
        self.total, self.count, self.started = 0, 0, time.monotonic()

    def refuse(self, size: int, packed: int = 0) -> str:
        if self.count >= MAX_EXTRACTED:
            return "member limit"
        if size > MAX_MEMBER_BYTES or self.total + size > MAX_TOTAL_BYTES:
            return "size limit"
        if packed and size > 1 << 20 and size > MAX_RATIO * packed:
            return "compression ratio (possible zip bomb)"
        if time.monotonic() - self.started > TIME_BUDGET:
            return "time limit"
        return ""

    def add(self, size: int) -> None:
        self.total += size
        self.count += 1


def _zip(data: bytes) -> Listing:
    listing, budget = Listing(), _Budget()
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError, struct.error, NotImplementedError) as exc:
        listing.notes.append("ZIP directory unreadable: {0}".format(str(exc)[:100]))
        return listing
    infos = [item for item in archive.infolist() if not item.is_dir()]
    if len(infos) > MAX_MEMBERS:
        listing.notes.append("{0} members, first {1} listed".format(len(infos), MAX_MEMBERS))
    for info in infos[:MAX_MEMBERS]:
        member = Member(info.filename, info.file_size)
        listing.members.append(member)
        member.why = budget.refuse(info.file_size, info.compress_size)
        if member.why:
            continue
        if info.compress_type == 99:             # WinZip AES: zipfile cannot read it, 7-Zip below can
            member.why = "AES-encrypted ZIP member"
            continue
        passwords: Tuple[Optional[bytes], ...] = PASSWORDS if info.flag_bits & 1 else (None,)
        for password in passwords:
            try:
                with archive.open(info, pwd=password) as handle:
                    blob = handle.read(MAX_MEMBER_BYTES + 1)     # the declared size may lie
            except RuntimeError:
                member.why = "password protected"
                continue
            except (zipfile.BadZipFile, zlib.error, OSError, EOFError, NotImplementedError, ValueError) as exc:
                member.why = "not readable ({0})".format(str(exc)[:60])
                continue
            if len(blob) > MAX_MEMBER_BYTES:
                member.why = "size limit (declared size was false)"
            else:
                member.data, member.why = blob, ""
                budget.add(len(blob))
            break
    if any(item.why.startswith("AES") for item in listing.members):
        retry = _seven_zip(data, "zip")
        if any(item.data is not None for item in retry.members):
            return retry
    listing.encrypted = any(item.data is None and ("password" in item.why or "AES" in item.why) for item in listing.members)
    return listing


def _tar(data: bytes) -> Listing:
    listing, budget = Listing(), _Budget()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for index, info in enumerate(archive):
                if index >= MAX_MEMBERS:
                    listing.notes.append("first {0} members listed".format(MAX_MEMBERS))
                    break
                if not info.isfile():
                    continue                     # links and devices are never followed
                member = Member(info.name, info.size, why=budget.refuse(info.size))
                listing.members.append(member)
                if not member.why:
                    handle = archive.extractfile(info)
                    member.data = handle.read(MAX_MEMBER_BYTES) if handle else b""
                    budget.add(len(member.data))
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        listing.notes.append("tar damaged: {0}".format(str(exc)[:100]))
    return listing


def _gzip(data: bytes, name: str) -> Listing:
    try:
        output = zlib.decompressobj(47).decompress(data, MAX_MEMBER_BYTES + 1)
    except zlib.error as exc:
        return Listing(notes=["gzip damaged: {0}".format(exc)])
    inner = Path(name).stem if name.lower().endswith((".gz", ".tgz")) else "content"
    if len(output) > MAX_MEMBER_BYTES:
        return Listing([Member(inner, len(output), None, "size limit")])
    if output[257:262] == b"ustar":
        return _tar(output)
    return Listing([Member(inner, len(output), output)])


def _iso_records(data: bytes, offset: int, size: int) -> Iterator[Tuple[bytes, int, int, bool]]:
    position, end = offset, min(len(data), offset + size)
    while position < end:
        length = data[position]
        if length == 0:                          # records do not cross sectors
            position = (position // 2048 + 1) * 2048
            continue
        record = data[position:position + length]
        position += length
        if len(record) < 34:
            return
        extent, = struct.unpack_from("<I", record, 2)
        bytes_, = struct.unpack_from("<I", record, 10)
        name = record[33:33 + record[32]]
        if name not in (b"\0", b"\x01"):
            yield name, extent * 2048, bytes_, bool(record[25] & 2)


def _iso(data: bytes) -> Listing:
    listing, budget = Listing(), _Budget()
    root = None
    wide = False
    for sector in range(16, 48):
        descriptor = data[sector * 2048:(sector + 1) * 2048]
        if descriptor[1:6] != b"CD001" or descriptor[0] == 255:
            break
        joliet = descriptor[0] == 2 and descriptor[88:91] in (b"%/@", b"%/C", b"%/E")
        if descriptor[0] == 1 and root is None or joliet:
            root = struct.unpack_from("<I", descriptor, 158)[0] * 2048, struct.unpack_from("<I", descriptor, 166)[0]
            wide = joliet
    if root is None:
        return Listing(notes=["no ISO 9660 volume descriptor"])
    queue, seen = [(root[0], root[1], "", 0)], set()
    while queue and len(listing.members) < MAX_MEMBERS:
        offset, size, prefix, depth = queue.pop(0)
        if offset in seen or depth > 12:
            continue
        seen.add(offset)
        for raw, start, length, folder in _iso_records(data, offset, min(size, 4 << 20)):
            name = raw.decode("utf-16-be" if wide else "latin-1", "replace").split(";")[0]
            if folder:
                queue.append((start, length, prefix + name + "/", depth + 1))
                continue
            member = Member(prefix + name, length, why=budget.refuse(length))
            listing.members.append(member)
            if not member.why:
                member.data = data[start:start + length]
                budget.add(len(member.data))
            if len(listing.members) >= MAX_MEMBERS:
                break
    if not listing.members:
        return _seven_zip(data, "iso")           # UDF-only images
    return listing


def _run_seven_zip(arguments: List[str], data: bytes, limit: int) -> Tuple[int, bytes]:
    """7-Zip on a copy of ``data``; only stdout is used. ``limit`` caps what is kept."""
    with tempfile.TemporaryDirectory(prefix="malnex_7z_") as work:
        source = Path(work) / "input.bin"
        source.write_bytes(data)
        output = Path(work) / "stdout.bin"
        with open(output, "wb") as handle:
            process = subprocess.Popen([str(SEVEN_ZIP)] + [str(source) if item == "@INPUT@" else item for item in arguments],
                                       stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.DEVNULL, cwd=work,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            deadline = time.monotonic() + SEVEN_ZIP_TIMEOUT
            while process.poll() is None:
                if time.monotonic() > deadline or os.path.getsize(output) > limit:
                    process.kill()
                    process.wait()
                    return -1, b""
                time.sleep(0.02)
        return process.returncode, output.read_bytes()[:limit]


def _seven_zip(data: bytes, kind: str) -> Listing:
    listing, budget = Listing(), _Budget()
    if not SEVEN_ZIP.is_file():
        listing.notes.append("7-Zip not found ({1}): {0} members cannot be listed".format(kind, SETUP_HINT))
        return listing
    password = "-p" + PASSWORDS[0].decode()
    code, output = _run_seven_zip(["l", "-slt", "-sccUTF-8", password, "--", "@INPUT@"], data, 8 << 20)
    text = output.decode("utf-8", "replace")
    if code not in (0, 1) or "----------" not in text:
        listing.encrypted = code == 2 and kind in ("7z", "rar")
        listing.notes.append("7-Zip could not list the {0} ({1})".format(
            kind, "names are encrypted, or the file is damaged" if listing.encrypted else "exit {0}".format(code)))
        return listing
    for block in re.split(r"\r?\n\r?\n", text.split("----------", 1)[1])[:MAX_MEMBERS + 1]:
        fields = dict(re.findall(r"(?m)^(\w[\w ]*) = ?([^\r\n]*)", block))
        name = fields.get("Path")
        if not name or fields.get("Folder") == "+" or fields.get("Attributes", "").startswith("D"):
            continue
        size = int(fields["Size"]) if fields.get("Size", "").isdigit() else 0
        packed = int(fields["Packed Size"]) if fields.get("Packed Size", "").isdigit() else 0
        member = Member(name, size, why=budget.refuse(size, packed or len(data)))
        listing.members.append(member)
        if member.why:
            continue
        # -spd: no wildcards in the member name; -so: to stdout, so no path from the archive is ever created
        try:
            code, blob = _run_seven_zip(["e", "-so", "-y", "-spd", password, "--", "@INPUT@", name], data, MAX_MEMBER_BYTES)
        except (OSError, ValueError):            # a name that cannot be passed on a command line
            code, blob = -1, b""
        if code in (0, 1) and (blob or not size):
            member.data = blob
            budget.add(len(blob))
        else:
            member.why = "password protected" if fields.get("Encrypted") == "+" else "not extracted (7-Zip exit {0})".format(code)
    listing.encrypted = any(item.data is None and item.why == "password protected" for item in listing.members)
    return listing


def read(data: bytes, kind: str, name: str = "") -> Listing:
    """Members of an archive / image of ``kind`` (``kinds.ARCHIVE_KINDS``)."""
    if kind == "zip":
        return _zip(data)
    if kind == "tar":
        return _tar(data)
    if kind == "gzip":
        return _gzip(data, name)
    if kind == "iso":
        return _iso(data)
    return _seven_zip(data, kind)


__all__ = ["Listing", "Member", "read"]
