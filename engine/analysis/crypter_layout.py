"""Crypter layout: two file-structure traits of a crypter stub, read from the PE's bytes (static, nothing runs).

* decoy import table - one DLL imported twice under different casing (``ADVAPI32.DLL`` and ``ADVAPI32.dll``) next to
  both C runtimes (``ucrtbase.dll`` and ``msvcrt.dll``). A linker writes one descriptor per DLL and links one CRT; a
  hand-built import table padded to look ordinary does not. On 21,467 clean PE files of this PC: case duplicates 9,
  both CRTs 0.
* block-cipher-like encrypted blob - a section or resource of 64 KiB or more, entropy 7 or more, where one aligned
  4-32 byte block (no zero byte, mostly distinct bytes, not text) repeats hundreds of times: the encryption is a fixed
  per-block transform (an XOR key, or xor/add/rotate per qword as in this crypter family), and the repeated block is
  what a zero block of the plaintext becomes. Compressed data and certificates do not repeat a block like that.

Both together are the crypter: ``crypter_payload`` (a strong ``encrypted_payload`` behaviour in the verdict when the
file is unsigned). One alone is a weak file-structure finding.
"""

from __future__ import annotations

import collections
import math
from pathlib import Path
from typing import List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

MIN_BLOB = 64 * 1024
MAX_BLOB = 32 * 1024 * 1024
MIN_ENTROPY = 7.0
MIN_REPEATS = 256
MIN_SHARE = 0.02
PERIODS = (4, 8, 16, 32)
DECOY_WEIGHT = 10
REPKEY_WEIGHT = 10
CRYPTER_WEIGHT = 25
_CRTS = ("ucrtbase.dll", "msvcrt.dll")


def _entropy(blob: bytes) -> float:
    counts = collections.Counter(blob)
    total = len(blob)
    return -sum(n / total * math.log2(n / total) for n in counts.values()) if total else 0.0


def repeating_key(blob: bytes) -> Optional[Tuple[str, int, int]]:
    """``(key hex, repeats, period)`` of a block that repeats like an XOR key in an encrypted blob, else None."""
    best = None
    for period in PERIODS:
        counts = collections.Counter(blob[i:i + period] for i in range(0, len(blob) - period + 1, period))
        key, repeats = counts.most_common(1)[0]
        printable = sum(32 <= b < 127 for b in key)
        if 0 in key or len(set(key)) < 0.75 * period or printable > period // 2:
            continue
        if repeats < MIN_REPEATS or repeats * period < MIN_SHARE * len(blob):
            continue
        if best is None or repeats * period > best[1] * best[2]:
            best = (key.hex(), repeats, period)
    return best


def _blobs(pe, data: bytes) -> List[Tuple[str, bytes]]:
    output = []
    for section in pe.sections:
        start, size = section.PointerToRawData, section.SizeOfRawData
        if MIN_BLOB <= size <= MAX_BLOB:
            output.append(("section " + section.Name.rstrip(b"\0").decode("latin-1"), data[start:start + size]))

    def walk(directory, path: str, depth: int) -> None:
        for entry in getattr(directory, "entries", []) or []:
            label = path + "/" + str(entry.name or entry.id)
            if hasattr(entry, "directory") and depth < 4:
                walk(entry.directory, label, depth + 1)
            elif hasattr(entry, "data"):
                size = entry.data.struct.Size
                if MIN_BLOB <= size <= MAX_BLOB:
                    try:
                        offset = pe.get_offset_from_rva(entry.data.struct.OffsetToData)
                    except Exception:
                        continue
                    output.append(("resource " + label.lstrip("/"), data[offset:offset + size]))

    walk(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "", 0)
    return output


def scan(sample: Path, trusted: bool = False) -> Tuple[Tuple[StaticFinding, ...], List[str]]:
    """``(findings, lines)``; never raises. ``trusted`` (verified signature): weight 0."""
    try:
        import pefile

        data = Path(sample).read_bytes()
        if data[:2] != b"MZ":
            return (), []
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                               pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    except Exception:
        return (), []
    names = [entry.dll.decode("latin-1") for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []]
    spellings = collections.defaultdict(set)
    for name in names:
        spellings[name.lower()].add(name)
    doubled = sorted(" and ".join(sorted(v)) for v in spellings.values() if len(v) > 1)
    decoy = ""
    if doubled and all(crt in spellings for crt in _CRTS):
        decoy = "decoy import table: {0} imported twice under different casing, next to both C runtimes ({1})".format(
            "; ".join(doubled[:2]), " and ".join(_CRTS))
    keyed = ""
    for label, blob in _blobs(pe, data):
        if _entropy(blob) < MIN_ENTROPY:
            continue
        hit = repeating_key(blob)
        if hit:
            keyed = "{0} ({1:,} bytes, entropy {2:.2f}) is encrypted {3} bytes at a time with a fixed key: the block {4} (a zero " \
                    "block of the plaintext) repeats {5:,} times".format(label, len(blob), _entropy(blob), hit[2], hit[0], hit[1])
            break
    findings: List[StaticFinding] = []
    if decoy and keyed:
        text = "crypter: {0}; {1}".format(decoy, keyed)
        findings.append(StaticFinding("crypter_payload", text, 0 if trusted else CRYPTER_WEIGHT, "import table, " + keyed.split(" (")[0]))
    elif decoy:
        findings.append(StaticFinding("decoy_imports", decoy, 0 if trusted else DECOY_WEIGHT, "import table"))
    elif keyed:
        findings.append(StaticFinding("repeating_key_blob", keyed, 0 if trusted else REPKEY_WEIGHT, keyed.split(" (")[0]))
    return tuple(findings), [item.description for item in findings]
