"""AutoIt v3 compiled scripts (L2): find the AU3 container, decrypt it and rebuild the script, all statically.

Container: the 16-byte AutoIt magic + ``AU3!`` + ``EA05`` / ``EA06`` (old builds: in the overlay; 3.3.x: in the RT_RCDATA
resource named ``SCRIPT``; a ``.a3x`` file starts with it). After the 16-byte checksum block come ``FILE`` records: type
string, name, flags, sizes, an Adler-32, two FILETIMEs and the encrypted body. EA05 xors with an MT19937 byte stream,
EA06 with AutoIt's "LAME" lagged-Fibonacci generator; bodies may be LZSS-compressed (``EA05``/``EA06`` blob header). The
EA06 ``>>>AUTOIT SCRIPT<<<`` body is a token stream that is rebuilt into source text.

The algorithm follows AutoIt-Ripper (https://github.com/nazywam/AutoIt-Ripper, MIT); its token tables are copied in
``autoit_tables.py``. When ``autoit_ripper`` is installed it is used as a cross-check / fallback. Nothing from the
sample is executed: decryption is xor with a keystream, the script is only rebuilt as text. Bounded by size and time.

Children: ``script.au3`` (triaged as a script) and every ``FileInstall`` payload under its own (sanitised) name.
"""

from __future__ import annotations

import hashlib
import re
import struct
import time
import zlib
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from engine.lang import LangResult

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

AU3_MAGIC = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d")
MAX_DATA = 64 * 1024 * 1024
MAX_FILES = 64
MAX_BODY = 16 * 1024 * 1024
MAX_SCRIPT = 10 * 1000 * 1000
SECONDS = 25.0

# (ResType, (SubType xor, SubType key add), (Name xor, Name key add), Size xor, Crc xor, Content key add, unicode)
_KEYS = {
    "EA05": (0x16FA, (0x29BC, 0xA25E), (0x29AC, 0xF25E), 0x45AA, 0xC3D2, 0x22AF, False),
    "EA06": (0x18EE, (0xADBC, 0xB33F), (0xF820, 0xF479), 0x87BC, 0xA685, 0x2477, True),
}


class _Stop(Exception):
    pass


# ---------------------------------------------------------------- keystreams
def _lame_stream(seed: int, length: int) -> bytes:
    """AutoIt EA06 'LAME' generator. Each output byte = top byte of the 2nd of two steps (the reference builds a double
    1.rolled/2^32 and takes int(x*256): identical to rolled >> 24)."""
    grp = [0] * 17
    for i in range(17):
        seed = (1 - seed * 0x53A9B4FB) & 0xFFFFFFFF
        grp[i] = seed
    c0, c1 = 0, 10

    def step() -> int:
        nonlocal c0, c1
        a, b = grp[c0], grp[c1]
        rolled = ((((a << 9) | (a >> 23)) & 0xFFFFFFFF) + (((b << 13) | (b >> 19)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        grp[c0] = rolled
        c0 = c0 - 1 if c0 else 16
        c1 = c1 - 1 if c1 else 16
        return rolled

    for _ in range(9):
        step()
    out = bytearray(length)
    for i in range(length):
        step()
        out[i] = step() >> 24
    return bytes(out)


def _mt_stream(seed: int, length: int) -> bytes:
    """AutoIt EA05 MT19937 variant (as in AutoIt-Ripper mt.py)."""
    st = [0] * 624
    st[0] = seed & 0xFFFFFFFF
    for i in range(1, 624):
        last = st[i - 1]
        st[i] = (i + 0x6C078965 * (last ^ (last >> 30))) & 0xFFFFFFFF

    def twist() -> None:
        for i in range(227):
            v = st[i + 397] ^ ((st[i] ^ ((st[i + 1] ^ st[i]) & 0x7FFFFFFE)) >> 1)
            if st[i + 1] & 1:
                v ^= 0x9908B0DF
            st[i] = v
        for i in range(396):
            v = st[i] ^ ((st[i + 227] ^ ((st[i + 228] ^ st[i + 227]) & 0x7FFFFFFE)) >> 1)
            if st[i + 228] & 1:
                v ^= 0x9908B0DF
            st[227 + i] = v
        v = st[396] ^ ((st[623] ^ ((st[0] ^ st[623]) & 0x7FFFFFFE)) >> 1)
        if st[0] & 1:
            v ^= 0x9908B0DF
        st[623] = v

    out = bytearray(length)
    for n in range(length):
        if n % 624 == 0:
            twist()
        r = st[n % 624]
        r = ((((r >> 11) ^ r) & 0xFF3A58AD) << 7) ^ (r >> 11) ^ r
        r = (((r & 0xFFFFDF8C) << 15) ^ r ^ ((((r & 0xFFFFDF8C) << 15) ^ r) >> 18)) >> 1
        out[n] = r & 0xFF
    return bytes(out)


def _decrypt(version: str, data: bytes, key: int) -> bytes:
    stream = (_lame_stream if version == "EA06" else _mt_stream)(key & 0xFFFFFFFF, len(data))
    return bytes(a ^ b for a, b in zip(data, stream))


# ---------------------------------------------------------------- LZSS
class _Bits:
    def __init__(self, data: bytes) -> None:
        self.value = int.from_bytes(data, "big") if data else 0
        self.left = len(data) * 8

    def get(self, num: int) -> int:
        if num > self.left:
            raise _Stop("bit stream exhausted")
        self.left -= num
        return (self.value >> self.left) & ((1 << num) - 1)


def _match_len(bits: _Bits) -> int:
    length, add = 0, 0
    for length, nbits, more in ((3, 2, 0b11), (6, 3, 0b111), (13, 5, 0b11111), (44, 8, 255), (299, 8, 255)):
        add = bits.get(nbits)
        if add != more:
            return length + add
    while True:
        length += 255
        add = bits.get(8)
        if add != 255:
            return length + add


def _decompress(blob: bytes) -> Optional[bytes]:
    magic = blob[:4]
    if magic not in (b"EA05", b"EA06") or len(blob) < 8:
        return None
    size = struct.unpack(">I", blob[4:8])[0]
    if size > MAX_SCRIPT:
        return None
    literal = 1 if magic == b"EA06" else 0
    bits = _Bits(blob[8:])
    out = bytearray()
    try:
        while len(out) < size:
            if bits.get(1) == literal:
                out.append(bits.get(8))
                continue
            offset = bits.get(15)
            length = _match_len(bits)
            if offset == 0 or offset > len(out):
                return None
            start = len(out) - offset
            for i in range(length):          # overlapping copy
                out.append(out[start + i])
    except _Stop:
        return None
    return bytes(out[:size])


# ---------------------------------------------------------------- EA06 token stream -> source
def _tables() -> Tuple[tuple, tuple, tuple]:
    try:
        from engine.lang import autoit_tables as tables
        return tables.KEYWORDS, tables.FUNCTIONS, tables.MACROS
    except Exception:
        return (), (), ()


def _deassemble(data: bytes, deadline: float) -> Tuple[str, Dict[str, Any]]:
    keywords, functions, macros = _tables()
    kw_case = {item.upper(): item for item in keywords}
    fn_case = {item.upper(): item for item in functions}
    mc_case = {item.upper(): item for item in macros}
    ops = {0x40: ",", 0x41: "=", 0x42: ">", 0x43: "<", 0x44: "<>", 0x45: ">=", 0x46: "<=", 0x47: "(", 0x48: ")",
           0x49: "+", 0x4A: "-", 0x4B: "/", 0x4C: "*", 0x4D: "&", 0x4E: "[", 0x4F: "]", 0x50: "==", 0x51: "^",
           0x52: "+=", 0x53: "-=", 0x54: "/=", 0x55: "*=", 0x56: "&=", 0x57: "?", 0x58: ":"}
    info: Dict[str, Any] = {"lines_declared": 0, "lines_rebuilt": 0, "complete": False, "unknown_ids": 0}
    off = 0
    n = len(data)

    def u32() -> int:
        nonlocal off
        if off + 4 > n:
            raise _Stop("eof")
        value = struct.unpack_from("<I", data, off)[0]
        off += 4
        return value

    def xstr() -> str:
        nonlocal off
        key = u32()
        if key > n or off + key * 2 > n:
            raise _Stop("string out of bounds")
        raw = bytearray(data[off:off + key * 2])
        off += key * 2
        lo, hi = key & 0xFF, (key >> 8) & 0xFF
        raw[0::2] = bytes(b ^ lo for b in raw[0::2])
        raw[1::2] = bytes(b ^ hi for b in raw[1::2])
        return raw.decode("utf-16-le", "replace")

    lines_no = u32() if n >= 4 else 0
    info["lines_declared"] = lines_no
    out: List[str] = []
    items: List[str] = []
    indent = next_indent = 0
    opens = ("While", "Do", "For", "Select", "Switch", "Func", "If")
    closes = ("WEnd", "Until", "Next", "EndSelect", "EndSwitch", "EndFunc", "EndIf")

    def keyword(word: str) -> str:
        nonlocal indent, next_indent
        if word in opens:
            next_indent += 1
        if word in ("Case", "Else", "ElseIf"):
            indent -= 1
        if word in closes:
            next_indent -= 1
            indent -= 1
        if word == "Then" and off < n and data[off] != 0x7F:
            next_indent -= 1
        if word == "EndFunc":
            next_indent = 0
        return word

    try:
        while len(out) < lines_no:
            if off >= n:
                break
            if len(out) % 512 == 0 and time.monotonic() > deadline:
                break
            op = data[off]
            off += 1
            if op == 0x7F:
                out.append("\t" * max(0, indent) + " ".join(items))
                items = []
                indent = next_indent
            elif op == 0x00:
                idx = u32()
                if idx < len(keywords):
                    items.append(keyword(keywords[idx]))
                else:
                    info["unknown_ids"] += 1
                    items.append("<keyword#{0}>".format(idx))
            elif op == 0x01:
                idx = u32()
                if idx < len(functions):
                    items.append(functions[idx])
                else:
                    info["unknown_ids"] += 1
                    items.append("<function#{0}>".format(idx))
            elif op == 0x05:
                items.append(str(u32()))
            elif op == 0x10:
                lo = u32()
                items.append(str((u32() << 32) | lo))
            elif op == 0x20:
                if off + 8 > n:
                    raise _Stop("eof")
                items.append(repr(struct.unpack_from("<d", data, off)[0]))
                off += 8
            elif op == 0x30:
                word = xstr()
                items.append(keyword(kw_case.get(word.upper(), word)))
            elif op == 0x31:
                word = xstr()
                items.append(fn_case.get(word, word))
            elif op == 0x32:
                word = xstr()
                items.append("@" + mc_case.get(word, word))
            elif op == 0x33:
                items.append("$" + xstr())
            elif op in (0x34, 0x37):
                items.append(xstr())
            elif op == 0x35:
                items.append("." + xstr())
            elif op == 0x36:
                items.append('"' + xstr().replace('"', '""') + '"')
            elif op in ops:
                items.append(ops[op])
            else:
                info["stopped_at"] = "unknown opcode 0x{0:02x} at token offset {1}".format(op, off - 1)
                break
    except _Stop as exc:
        info["stopped_at"] = str(exc)
    if items:
        out.append(" ".join(items))
    info["lines_rebuilt"] = len(out)
    info["complete"] = lines_no > 0 and len(out) >= lines_no and "stopped_at" not in info
    return "\r\n".join(out) + "\r\n", info


# ---------------------------------------------------------------- container
def _containers(data: bytes) -> List[Tuple[int, str]]:
    """(offset of the 16-byte magic, version) for every AU3 container in the file (overlay, resource, .a3x)."""
    found: List[Tuple[int, str]] = []
    pos = data.find(AU3_MAGIC)
    while pos >= 0 and len(found) < 8:
        tag = data[pos + 16:pos + 24]
        if tag[:4] == b"AU3!" and tag[4:8] in (b"EA05", b"EA06"):
            found.append((pos, tag[4:8].decode()))
        pos = data.find(AU3_MAGIC, pos + 16)
    return found


def _script_resource(data: bytes) -> Optional[Tuple[int, int]]:
    """(file offset, size) of RT_RCDATA\\SCRIPT, via pefile (resources only)."""
    if data[:2] != b"MZ":
        return None
    try:
        import pefile  # type: ignore
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        for entry in getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None).entries if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE") else ():
            if entry.id != pefile.RESOURCE_TYPE["RT_RCDATA"]:
                continue
            for sub in entry.directory.entries:
                if sub.name is not None and bytes(sub.name.string or b"").upper() == b"SCRIPT":
                    leaf = sub.directory.entries[0].data.struct
                    return pe.get_offset_from_rva(leaf.OffsetToData), int(leaf.Size)
    except Exception:
        return None
    return None


def _read_string(data: bytes, off: int, version: str, keys: Tuple[int, int]) -> Tuple[Optional[str], int]:
    if off + 4 > len(data):
        raise _Stop("eof")
    length = struct.unpack_from("<I", data, off)[0] ^ keys[0]
    off += 4
    unicode = _KEYS[version][6]
    size = length * 2 if unicode else length
    if size > 0x10000 or off + size > len(data):
        raise _Stop("string length out of range")
    plain = _decrypt(version, data[off:off + size], length + keys[1])
    try:
        return plain.decode("utf-16-le" if unicode else "utf-8"), off + size
    except UnicodeDecodeError:
        return None, off + size


def _parse(data: bytes, start: int, version: str, deadline: float, notes: List[str]) -> Iterator[Dict[str, Any]]:
    """Yield FILE records from ``start`` (the 16-byte checksum block that follows the AU3!EAxx tag)."""
    res_type, sub_keys, name_keys, size_key, crc_key, content_key, _unicode = _KEYS[version]
    checksum = sum(data[start:start + 16]) if version == "EA05" else 0
    off = start + 16
    for _index in range(MAX_FILES):
        if time.monotonic() > deadline:
            notes.append("time budget reached while reading FILE records")
            return
        if _decrypt(version, data[off:off + 4], res_type) != b"FILE":
            return
        off += 4
        subtype, off = _read_string(data, off, version, sub_keys)
        name, off = _read_string(data, off, version, name_keys)
        if subtype is None or name is None:
            notes.append("undecodable FILE type/name: stopped")
            return
        record: Dict[str, Any] = {"type": subtype, "name": name}
        if subtype == ">>>AUTOIT NO CMDEXECUTE<<<":
            off += 1
            skip = (struct.unpack_from("<I", data, off)[0] ^ size_key) + 0x18
            off += 4 + skip
            record["skipped"] = True
            yield record
            continue
        if off + 13 + 16 > len(data):
            notes.append("truncated FILE header")
            return
        compressed = data[off]
        size_c, size_u, crc = struct.unpack_from("<III", data, off + 1)
        size_c, size_u, crc = size_c ^ size_key, size_u ^ size_key, crc ^ crc_key
        off += 13
        hi1, lo1, hi2, lo2 = struct.unpack_from("<IIII", data, off)
        off += 16
        record.update(compressed=compressed, size_compressed=size_c, size=size_u,
                      created=_filetime((hi1 << 32) | lo1), modified=_filetime((hi2 << 32) | lo2))
        if size_c > MAX_BODY or off + size_c > len(data):
            notes.append("FILE {0!r}: body size {1} out of range".format(subtype[:60], size_c))
            return
        body = _decrypt(version, data[off:off + size_c], checksum + content_key)
        off += size_c
        record["crc_ok"] = zlib.adler32(body) == crc
        if not record["crc_ok"]:
            notes.append("FILE {0!r}: Adler-32 mismatch (wrong key or damaged container)".format(subtype[:60]))
            record["data"] = None
            yield record
            return
        if compressed == 1:
            plain = _decompress(body)
            if plain is None:
                notes.append("FILE {0!r}: LZSS decompression failed".format(subtype[:60]))
                record["data"] = None
                yield record
                continue
            body = plain
        record["data"] = body
        yield record


def _filetime(value: int) -> str:
    if not value:
        return ""
    try:
        seconds = value / 10_000_000 - 11644473600
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))
    except (OverflowError, OSError, ValueError):
        return ""


def _safe_name(name: str, used: set) -> str:
    base = re.split(r"[\\/]", name.strip())[-1] or "file"
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)[:80].lstrip(".") or "file"
    if base.lower() in ("script.au3",):
        base = "fileinstall_" + base
    candidate, n = base, 1
    while candidate.lower() in used:
        n += 1
        candidate = "{0}_{1}".format(n, base)
    used.add(candidate.lower())
    return candidate


def _ripper(data: bytes) -> Optional[List[Tuple[str, bytes]]]:
    """Use autoit_ripper when installed (pure Python, static). None when absent or it fails."""
    try:
        import logging
        from autoit_ripper import extract as ripper_extract  # type: ignore
        logging.getLogger("autoit_ripper").setLevel(logging.CRITICAL)
        return ripper_extract(data=data)
    except Exception:
        return None


_SUSPICIOUS_AU3 = (
    ("process injection", r"(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|ZwUnmapViewOfSection|"
                          r"SetThreadContext|NtResumeThread|QueueUserAPC)"),
    ("in-memory shellcode / RunPE", r"(DllCallAddress|CallWindowProc\w*\"?\s*,\s*\"?ptr|VirtualProtect|RtlMoveMemory)"),
    ("binary blob decoded at run time", r"(BinaryToString|_Base64Decode|_Crypt_DecryptData|StringReverse)"),
    ("persistence", r"(CurrentVersion\\\\?Run|schtasks|@StartupDir|RegWrite)"),
    ("anti-analysis", r"(IsDebuggerPresent|CheckRemoteDebuggerPresent|vmtoolsd|VBoxService|SbieDll|ProcessExists)"),
)


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    deadline = time.monotonic() + SECONDS
    data = data[:MAX_DATA]
    containers = _containers(data)
    resource = _script_resource(data)
    text_marker = any(marker in data for marker in (b">AUTOIT SCRIPT<", b"AutoIt v3", b"A\x00u\x00t\x00o\x00I\x00t\x00 \x00v\x003",
                                                     b"AU3_GetPluginDetails", b">>>AUTOIT NO CMDEXECUTE<<<"))
    if not containers and resource is None and not text_marker:
        return None
    if not containers and resource is None:
        # only strings: AutoIt interpreter (AutoIt3.exe, a stub without a script) or an exe that merely mentions AutoIt
        if not re.search(rb"A\x00u\x00t\x00o\x00I\x00t\x00 \x00v\x003\x00 \x00S\x00c\x00r\x00i\x00p\x00t|AutoIt v3 Script", data):
            return None
    result = LangResult("autoit")
    notes: List[str] = []
    out: Dict[str, Any] = {"containers": [], "files": [], "notes": notes}
    version = re.search(rb"F\x00i\x00l\x00e\x00V\x00e\x00r\x00s\x00i\x00o\x00n\x00\x00\x00(?:\x00\x00)?((?:[0-9.]\x00){3,20})", data)
    au3_version = re.search(rb"AutoIt v3\.(\d+)\.(\d+)(?:\.(\d+))?", data)
    if au3_version:
        out["autoit_version_string"] = au3_version.group(0).decode("latin-1")
    if version:
        out["file_version"] = version.group(1).decode("utf-16-le", "replace")

    starts: List[Tuple[int, str, str]] = [(pos + 24, ver, "magic @0x{0:x}".format(pos)) for pos, ver in containers]
    if resource is not None:
        roff, rsize = resource
        out["script_resource"] = {"offset": roff, "size": rsize}
        if not any(roff <= pos < roff + rsize for pos, _v, _w in starts):
            tag = data[roff + 16:roff + 24]
            ver = tag[4:8].decode("latin-1") if tag[:4] == b"AU3!" and tag[4:8] in (b"EA05", b"EA06") else "EA06"
            starts.append((roff + 0x18, ver, "RT_RCDATA\\SCRIPT"))

    records: List[Dict[str, Any]] = []
    for start, ver, where in starts:
        container = {"where": where, "format": ver, "files": 0}
        out["containers"].append(container)
        try:
            for record in _parse(data, start, ver, deadline, notes):
                records.append(record)
                container["files"] += 1
        except _Stop as exc:
            notes.append("{0}: {1}".format(where, exc))
        except Exception as exc:   # never raise into the pipeline
            notes.append("{0}: {1}: {2}".format(where, type(exc).__name__, str(exc)[:120]))
        if records:
            break

    used: set = set()
    script_info: Dict[str, Any] = {}
    produced = [r for r in records if r.get("data")]
    if not produced:
        ripped = _ripper(data)
        if ripped:
            notes.append("container decoded by autoit_ripper (stdlib decoder found no records)")
            records = [{"type": ">>>AUTOIT SCRIPT<<<" if name == "script.au3" else name, "name": name, "data": blob,
                        "rebuilt": True} for name, blob in ripped]
    for record in records:
        blob = record.pop("data", None)
        entry = {k: v for k, v in record.items() if k != "rebuilt"}
        if blob is not None:
            entry["sha256"] = hashlib.sha256(blob).hexdigest()
            entry["bytes"] = len(blob)
        subtype = record.get("type", "")
        if blob is not None and subtype in (">>>AUTOIT SCRIPT<<<", ">AUTOIT UNICODE SCRIPT<", ">AUTOIT SCRIPT<"):
            if subtype == ">>>AUTOIT SCRIPT<<<" and not record.get("rebuilt"):
                text, script_info = _deassemble(blob, deadline + 10)
                script = text.encode("utf-8")
            elif subtype == ">AUTOIT UNICODE SCRIPT<" and not record.get("rebuilt"):
                script = blob.decode("utf-16-le", "replace").encode("utf-8")
            else:
                script = blob
            name = "script.au3" if "script.au3" not in used else _safe_name("script.au3", used)
            used.add(name)
            result.children.append((name, script))
            entry.update(child=name, script_sha256=hashlib.sha256(script).hexdigest(), script_bytes=len(script))
        elif blob is not None:
            name = _safe_name(subtype if not subtype.startswith(">") else (record.get("name") or "file"), used)
            result.children.append((name, blob))
            entry["child"] = name
            entry["is_pe"] = blob[:2] == b"MZ"
        out["files"].append(entry)
    if script_info:
        out["script"] = script_info

    # facts, lines, findings
    script_blob = next((blob for name, blob in result.children if name == "script.au3"), b"")
    fmt = "/".join(sorted({c["format"] for c in out["containers"]})) or "strings only"
    result.lines.append("AutoIt v3 compiled script ({0}{1})".format(fmt, ", " + out["autoit_version_string"] if "autoit_version_string" in out else ""))
    if script_blob:
        result.lines.append("script.au3 rebuilt: {0} bytes, {1} line(s){2}".format(
            len(script_blob), script_info.get("lines_rebuilt", script_blob.count(b"\n")),
            "" if script_info.get("complete", True) else " (partial: {0})".format(script_info.get("stopped_at", "incomplete"))))
    installs = [f for f in out["files"] if f.get("child") and f.get("child") != "script.au3" and not str(f.get("child")).startswith("script")]
    if installs:
        result.lines.append("{0} FileInstall payload(s): {1}".format(len(installs), ", ".join(str(f["child"]) for f in installs[:8])))
    if out["containers"] and not records:
        result.lines.append("AU3 container found but no FILE record decoded")
    result.lines.extend(notes[:3])

    pe_payloads = [f for f in installs if f.get("is_pe")]
    if pe_payloads:
        result.findings.append(StaticFinding("embedded_payload", "AutoIt script carries {0} executable FileInstall payload(s): {1}".format(
            len(pe_payloads), ", ".join(str(f["child"]) for f in pe_payloads[:4])), 6, "AU3 container"))
    if script_blob:
        text = script_blob.decode("utf-8", "replace")
        hits = [label for label, pattern in _SUSPICIOUS_AU3 if re.search(pattern, text, re.I)]
        big_hex = len(re.findall(r"0x[0-9A-Fa-f]{2000,}", text))
        if big_hex:
            hits.append("{0} large hex blob(s) in the script".format(big_hex))
        out["script_indicators"] = hits
        if hits:
            weight = 6 if ("process injection" in hits or "in-memory shellcode / RunPE" in hits) and len(hits) >= 2 else 3
            result.findings.append(StaticFinding("autoit_script", "AutoIt script: " + "; ".join(hits), weight, "script.au3"))
        result.strings.extend(sorted(set(re.findall(r'"([^"\r\n]{6,200})"', text)))[:2000])
    result.strings.extend(str(f.get("type")) for f in out["files"] if f.get("type") and not str(f["type"]).startswith(">"))
    result.facts = out
    if script_blob:
        result.next_step = ("Triage the child script.au3 (rebuilt from the EA06 tokens: names of variables and functions are original, "
                            "comments are gone). Look for DllCall/DllStruct shellcode loaders, large hex or base64 blobs and "
                            "FileInstall payloads; triage each payload child as its own case.")
    elif out["containers"]:
        result.next_step = ("AU3 container present but not decoded statically: try autoit-ripper / myAut2Exe on a copy "
                            "(both are static), or check for a modified AutoIt stub with custom keys.")
    else:
        result.next_step = "AutoIt strings only: likely the AutoIt interpreter or a stub; look for an external .a3x / .au3 next to it."
    return result
