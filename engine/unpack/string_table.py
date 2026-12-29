"""Encrypted string tables where every entry has its own key (static, nothing executed).

Pattern (case ad9cc87b, "BrowserCloud" RAT): a table of ``{pointer, length}`` entries in .rdata/.data; entry *i* is
RC4-decrypted with ``key || index`` (index as u16 little-endian). One fixed-key recipe cannot decode that, so this
module finds and decodes such tables itself:

* ``find_tables``  - arrays of (pointer into the image, small length) entries, 16 or more in a row;
* ``key_candidates`` - 8..32-byte data blocks referenced by the functions that hold an RC4 KSA / XOR loop (from the
  Ghidra export), plus stack-built keys;
* ``decode``       - tries rc4 / xor with the key alone or with the entry index appended / prepended (u8, u16le,
  u32le); a table is accepted when >= 70 % of its entries become readable text.

Manual form (recipe_tool / knowledge recipe ``"kind": "string_table"``)::

    {"table_va": "0x14003CA90", "count": 173, "stride": 16, "ptr_size": 8, "len_offset": 8, "len_size": 2,
     "cipher": "rc4", "key_hex": "f8a6...", "index": "suffix_u16le"}
"""

from __future__ import annotations

import json
import re
import struct
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from engine.lang._bin import Image

INDEX_MODES = ("none", "suffix_u16le", "suffix_u8", "suffix_u32le", "prefix_u16le", "prefix_u8")
CIPHERS = ("rc4", "xor")
MIN_ENTRIES = 16
MAX_LEN = 4096
ACCEPT = 0.70
_PRINTABLE = set(range(0x20, 0x7F)) | {9, 10, 13}


def _rc4(key: bytes, data: bytes) -> bytes:
    box = list(range(256))
    j = 0
    for i in range(256):
        j = (j + box[i] + key[i % len(key)]) & 0xFF
        box[i], box[j] = box[j], box[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + box[i]) & 0xFF
        box[i], box[j] = box[j], box[i]
        out.append(byte ^ box[(box[i] + box[j]) & 0xFF])
    return bytes(out)


def _xor(key: bytes, data: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _entry_key(key: bytes, index: int, mode: str) -> bytes:
    if mode == "none":
        return key
    packed = {"u8": struct.pack("<B", index & 0xFF), "u16le": struct.pack("<H", index & 0xFFFF),
              "u32le": struct.pack("<I", index & 0xFFFFFFFF)}[mode.split("_", 1)[1]]
    return key + packed if mode.startswith("suffix") else packed + key


def _readable(blob: bytes) -> bool:
    text = blob.rstrip(b"\x00")
    if not text:
        return False
    if len(text) >= 4 and text[1::2] == b"\x00" * len(text[1::2]):      # UTF-16LE
        text = text[0::2]
    good = sum(1 for b in text if b in _PRINTABLE)
    return good / len(text) >= 0.95 and any(65 <= b <= 122 for b in text)


def _text(blob: bytes) -> str:
    raw = blob.rstrip(b"\x00")
    if len(raw) >= 4 and raw[1::2] == b"\x00" * len(raw[1::2]):
        return raw.decode("utf-16-le", "replace")
    return raw.decode("latin-1")


class _Mem:
    def __init__(self, data: bytes) -> None:
        self.image = Image(data)
        self.data = data
        self.base = self.image.image_base
        self.ptr = 8 if self.image.is64 else 4

    def read(self, va: int, size: int) -> Optional[bytes]:
        off = self.image.va_to_off(va)
        if off < 0 or off + size > len(self.data):
            return None
        return self.data[off:off + size]

    def mapped(self, va: int) -> bool:
        return self.image.va_to_off(va) >= 0

    def data_sections(self) -> List[Dict[str, int]]:
        return [s for s in self.image.sections if str(s.get("name", "")).strip("\x00").lower() in (".rdata", ".data", "rdata", "data")]


def find_tables(data: bytes, limit: int = 12) -> List[Dict[str, Any]]:
    """Candidate {pointer, length} tables: dicts for :func:`decode_table`."""
    mem = _Mem(data)
    if not mem.image.sections:
        return []
    found: List[Dict[str, Any]] = []
    for section in mem.data_sections():
        start, size = section["off"], section["rsize"]
        blob = data[start:start + size]
        va0 = mem.base + section["va"]
        for stride, len_off, len_size in ((16, 8, 2), (16, 8, 4), (16, 8, 8), (12, 8, 4), (8, 4, 4), (8, 4, 2), (16, 8, 1)):
            if stride < mem.ptr + len_size and (stride, len_off) != (8, 4):
                continue
            if mem.ptr == 8 and stride == 8:
                continue
            fmt_ptr = "<Q" if mem.ptr == 8 else "<I"
            fmt_len = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[len_size]
            pos = 0
            while pos + stride <= len(blob):
                run = 0
                cursor = pos
                while cursor + stride <= len(blob):
                    ptr = struct.unpack_from(fmt_ptr, blob, cursor)[0]
                    length = struct.unpack_from(fmt_len, blob, cursor + len_off)[0]
                    if not (1 <= length <= MAX_LEN and mem.mapped(ptr)):
                        break
                    run += 1
                    cursor += stride
                if run >= MIN_ENTRIES:
                    found.append({"table_va": va0 + pos, "count": run, "stride": stride, "ptr_size": mem.ptr,
                                  "len_offset": len_off, "len_size": len_size})
                    pos = cursor
                else:
                    pos += mem.ptr if run == 0 else stride
    found.sort(key=lambda item: -item["count"])
    unique: List[Dict[str, Any]] = []
    for item in found:
        if not any(abs(item["table_va"] - other["table_va"]) < other["count"] * other["stride"] for other in unique):
            unique.append(item)
    return unique[:limit]


def entries(data: bytes, table: Dict[str, Any]) -> List[bytes]:
    mem = _Mem(data)
    fmt_ptr = "<Q" if int(table.get("ptr_size", mem.ptr)) == 8 else "<I"
    fmt_len = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[int(table.get("len_size", 2))]
    out: List[bytes] = []
    for index in range(int(table["count"])):
        raw = mem.read(int(table["table_va"]) + index * int(table["stride"]), int(table["stride"]))
        if raw is None:
            break
        ptr = struct.unpack_from(fmt_ptr, raw, 0)[0]
        length = struct.unpack_from(fmt_len, raw, int(table.get("len_offset", mem.ptr)))[0]
        out.append(mem.read(ptr, min(length, MAX_LEN)) or b"")
    return out


def decode_table(data: bytes, table: Dict[str, Any], key: bytes, cipher: str, mode: str) -> Tuple[float, List[str]]:
    """(share of readable entries, decoded texts)."""
    blobs = entries(data, table)
    if not blobs:
        return 0.0, []
    run = _rc4 if cipher == "rc4" else _xor
    texts, good = [], 0
    for index, blob in enumerate(blobs):
        plain = run(_entry_key(key, index, mode), blob) if blob else b""
        ok = _readable(plain)
        good += ok
        texts.append(_text(plain) if ok else "")
    return good / len(blobs), texts


def key_candidates(data: bytes, raw: Optional[Dict[str, Any]], table_va: int, extra: Iterable[bytes] = ()) -> List[bytes]:
    """8..32-byte data blocks referenced by the code that walks the table: the functions that reference the table,
    their callees and callers (the decryptor and its key), nearest first; then ``extra`` (stack-built keys)."""
    mem = _Mem(data)
    keys: List[bytes] = []
    if raw:
        owner: Dict[int, int] = {}
        for function in raw.get("functions") or ():
            for head in function.get("heads") or ():
                owner[head] = function["entry"]
        refs = raw.get("references") or ()
        users = {owner.get(source) for source, target, kind in refs if target == table_va} - {None}
        near = set(users)
        for source, target, kind in refs:
            if kind == "c" and (owner.get(source) in users or target in users):
                near.add(target if owner.get(source) in users else owner.get(source))
        near.discard(None)
        targets = [target for source, target, kind in refs
                   if kind == "d" and owner.get(source) in near and target != table_va and mem.mapped(target)]
        for target in dict.fromkeys(targets):
            for size in (16, 32, 8, 24):
                blob = mem.read(target, size)
                if blob and len(set(blob)) >= size * 5 // 8 and blob not in keys:
                    keys.append(blob)
    keys += [k for k in extra if 4 <= len(k) <= 64 and k not in keys]
    return keys[:120]


def auto(data: bytes, raw: Optional[Dict[str, Any]] = None, extra_keys: Iterable[bytes] = (), seconds: float = 20.0
         ) -> List[Dict[str, Any]]:
    """Every table that decodes: ``{table, cipher, key_hex, index, share, strings}``."""
    deadline = time.monotonic() + seconds
    tables = find_tables(data)
    if not tables:
        return []
    results: List[Dict[str, Any]] = []
    extra_keys = list(extra_keys)
    for table in tables:
        keys = key_candidates(data, raw, table["table_va"], extra_keys)
        probe = dict(table, count=min(table["count"], 24))
        best = None
        for key in keys:
            for cipher in CIPHERS:
                for mode in INDEX_MODES:
                    if time.monotonic() > deadline:
                        return results
                    share, _texts = decode_table(data, probe, key, cipher, mode)
                    if share >= ACCEPT and (best is None or share > best[0]):
                        best = (share, key, cipher, mode)
            if best and best[0] >= 0.95:
                break
        if best:
            share, key, cipher, mode = best
            full_share, texts = decode_table(data, table, key, cipher, mode)
            if full_share >= ACCEPT:
                results.append({"table": table, "cipher": cipher, "key_hex": key.hex(), "index": mode,
                                "share": round(full_share, 3), "strings": texts})
    return results


def manual(data: bytes, spec: Dict[str, Any]) -> Dict[str, Any]:
    table = {"table_va": int(str(spec["table_va"]), 0), "count": int(spec["count"]), "stride": int(spec.get("stride", 16)),
             "ptr_size": int(spec.get("ptr_size", 8)), "len_offset": int(spec.get("len_offset", 8)),
             "len_size": int(spec.get("len_size", 2))}
    cipher = str(spec.get("cipher", "rc4"))
    mode = str(spec.get("index", "none"))
    if cipher not in CIPHERS or mode not in INDEX_MODES:
        raise ValueError("cipher must be one of {0}, index one of {1}".format(CIPHERS, INDEX_MODES))
    share, texts = decode_table(data, table, bytes.fromhex(str(spec["key_hex"])), cipher, mode)
    return {"table": table, "cipher": cipher, "key_hex": spec["key_hex"], "index": mode, "share": round(share, 3),
            "strings": texts}


def save(case: Path, results: Sequence[Dict[str, Any]]) -> Optional[Path]:
    """``layers\\string_table_<n>.txt`` (one decoded string per line, read-only) + ``layers\\string_tables.json``."""
    if not results:
        return None
    import stat

    folder = Path(case) / "layers"
    folder.mkdir(exist_ok=True)
    summary = []
    for number, item in enumerate(results, 1):
        path = folder / "string_table_{0}.txt".format(number)
        if path.exists():
            path.chmod(stat.S_IREAD | stat.S_IWRITE)
        path.write_text("\n".join(s for s in item["strings"] if s), encoding="utf-8")
        path.chmod(stat.S_IREAD)
        summary.append({k: v for k, v in item.items() if k != "strings"} | {
            "file": path.name, "decoded": sum(1 for s in item["strings"] if s),
            "table_va": "0x{0:X}".format(item["table"]["table_va"])})
    target = folder / "string_tables.json"
    target.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    return target


SOURCE = "string_table"
_URL = re.compile(r"^(?:wss?|https?|ftp)://[^\s/]+[^\s]*$", re.I)


def inject(raw_path: Path, results: Sequence[Dict[str, Any]]) -> int:
    """Add the decoded strings to the export's string list (address = the table entry), so L3 reads them like any
    other string. Idempotent: earlier injected strings (``source == string_table``) are replaced."""
    raw = json.loads(Path(raw_path).read_text(encoding="utf-8"))
    kept = [item for item in raw.get("strings") or () if item.get("source") != SOURCE]
    added = 0
    for item in results:
        table = item["table"]
        for index, text in enumerate(item["strings"]):
            if text:
                kept.append({"address": int(table["table_va"]) + index * int(table["stride"]), "value": text,
                             "source": SOURCE})
                added += 1
    if added or len(kept) != len(raw.get("strings") or ()):
        raw["strings"] = kept
        Path(raw_path).write_text(json.dumps(raw), encoding="utf-8")
    return added


def indicators(results: Sequence[Dict[str, Any]]) -> List[Dict[str, str]]:
    """URLs among the decoded strings (format strings with % left out)."""
    found: List[Dict[str, str]] = []
    for item in results:
        for text in item["strings"]:
            if text and "%" not in text and _URL.match(text) and len(text.split("://", 1)[1]) > 3:
                found.append({"kind": "url", "value": text, "layer": "string table 0x{0:X}".format(item["table"]["table_va"])})
    return found


def step(case: Path, raw_path: Path, data: bytes, seconds: float = 20.0) -> Tuple[List[Any], Dict[str, Any]]:
    """Pipeline step: (StaticFindings, facts). Never runs anything."""
    from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

    raw = json.loads(Path(raw_path).read_text(encoding="utf-8"))
    results = auto(data, raw, seconds=seconds)
    added = inject(raw_path, results)
    if not results:
        return [], {}
    save(case, results)
    findings = [StaticFinding(
        "obfuscated_strings", "encrypted string table at 0x{0:X}: {1} of {2} strings decoded statically ({3}, per-entry "
        "key mode {4})".format(item["table"]["table_va"], sum(1 for s in item["strings"] if s), item["table"]["count"],
                               item["cipher"], item["index"]), 10, "0x{0:X}".format(item["table"]["table_va"]))
        for item in results]
    facts = {"tables": [{"table_va": "0x{0:X}".format(item["table"]["table_va"]), "cipher": item["cipher"],
                         "key_hex": item["key_hex"], "index": item["index"], "share": item["share"]} for item in results],
             "strings_added": added, "indicators": indicators(results)}
    return findings, facts
