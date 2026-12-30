"""Prepender / file-infector signal (L2, static): the PE header claims one toolchain, the code at the entry point is another.

A prepending infector (Neshta and the like) puts its own body in front of the victim and keeps the victim's bytes after
it, often with the victim's PE header (or a copy of it) on top. The result looks like the victim's toolchain from the
headers and imports, while the bytes the entry point reaches are the virus's compiler runtime:

* the header imports the VB5/6 runtime (MSVBVM50/60), but the entry point is not ``push <VBHeader>; call ThunRTMain``,
  and every ``VB5!`` header sits in the overlay (the victim's bytes after the mapped image), not inside the image;
* Delphi RTL markers (``SOFTWARE\\Borland\\Delphi\\RTL``, ``Runtime error     at``, the Delphi entry prologue) sit inside
  the mapped image of that "VB6" file.

:func:`detect` returns the signal (or None); :func:`finding` the ``StaticFinding`` (category ``file_infector``) and
:func:`rebuild_host` tries the known host-restore layouts (recipes run by the engine: a ``concat`` source plus recipe
ops) and returns the victim only when it validates as a PE. Read-only; nothing is executed.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

WEIGHT_STRONG = 30      # header/EP mismatch + foreign runtime inside the image + victim header in the overlay
WEIGHT_WEAK = 15        # only two of the three
MAX_DATA = 64 * 1024 * 1024

_DELPHI_MARKERS = (b"SOFTWARE\\Borland\\Delphi\\RTL", b"Runtime error     at 00000000", b"Borland\\Delphi\\Locales",
                   b"Embarcadero\\Delphi", b"System.SysUtils", b"@System@")
#: Delphi program entry: push ebp; mov ebp,esp; add esp,-0x10 (or -0x0C / sub esp); [push ebx...]; mov eax, InitTable
_DELPHI_EP = re.compile(rb"\x55\x8b\xec(?:\x83\xc4[\xe0-\xf8]|\x83\xec[\x04-\x20])(?:[\x50-\x57]{0,3})\xb8.{4}\xe8", re.S)

#: known host-restore layouts: recipe_runner concat source over the infected file + recipe ops; ``seeds`` are where the
#: XOR seed may be read (relative to the end of the file) besides the constant candidates
LAYOUTS: Tuple[Dict[str, Any], ...] = (
    {"name": "neshta", "body": 0xA200, "head": 0x3E8, "seed_from_end": 0xA200 - 0x4D2, "seeds": (0,),
     "note": "Neshta: the victim's first 0xA200 bytes are the last 0xA200 bytes of the file, its first 0x3E8 bytes "
             "XORed with Delphi Random(255); the rest of the victim follows the virus body"},
)


class _Image:
    def __init__(self, data: bytes) -> None:
        self.ok = False
        self.sections: List[Tuple[int, int, int, int]] = []   # rva, vsize, raw, rsize
        self.entry = self.base = self.end = 0
        self.dlls: List[str] = []
        try:
            if data[:2] != b"MZ":
                return
            pe = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe:pe + 4] != b"PE\x00\x00":
                return
            count, = struct.unpack_from("<H", data, pe + 6)
            opt_size, = struct.unpack_from("<H", data, pe + 20)
            opt = pe + 24
            magic, = struct.unpack_from("<H", data, opt)
            if magic != 0x10B:
                return        # VB5/6 and the Delphi infectors are 32-bit
            self.entry, = struct.unpack_from("<I", data, opt + 16)
            self.base, = struct.unpack_from("<I", data, opt + 28)
            table = opt + opt_size
            for i in range(min(count, 96)):
                vsize, rva, rsize, raw = struct.unpack_from("<IIII", data, table + 40 * i + 8)
                self.sections.append((rva, vsize, raw, rsize))
                if rsize:
                    self.end = max(self.end, raw + rsize)
            imp_rva, = struct.unpack_from("<I", data, opt + 96 + 8)
            at = self.off(imp_rva)
            for i in range(64):
                if at < 0 or at + 20 * i + 20 > len(data):
                    break
                name_rva = struct.unpack_from("<I", data, at + 20 * i + 12)[0]
                if not name_rva:
                    break
                name_at = self.off(name_rva)
                if name_at >= 0:
                    self.dlls.append(data[name_at:name_at + 64].split(b"\x00")[0].decode("latin-1").lower())
            self.ok = True
        except struct.error:
            self.ok = False

    def off(self, rva: int) -> int:
        for sva, vsize, raw, rsize in self.sections:
            if sva <= rva < sva + max(vsize, rsize) and rva - sva < rsize:
                return raw + rva - sva
        return -1


def detect(data: bytes) -> Optional[Dict[str, Any]]:
    """The signal as a dict (``claimed``, ``entry_toolchain``, ``reasons``, ``weight``), or None."""
    data = data[:MAX_DATA]
    image = _Image(data)
    if not image.ok or not any(name.startswith(("msvbvm60", "msvbvm50")) for name in image.dlls):
        return None
    reasons: List[str] = []
    entry = image.off(image.entry)
    vb_entry = False
    if entry >= 0 and data[entry:entry + 1] == b"\x68" and data[entry + 5:entry + 6] == b"\xe8":
        pushed = struct.unpack_from("<I", data, entry + 1)[0]
        at = image.off(pushed - image.base)
        vb_entry = at >= 0 and data[at:at + 4] == b"VB5!"
    if vb_entry:
        return None          # a real VB5/6 entry point: push <VBHeader>; call ThunRTMain
    reasons.append("imports the VB5/6 runtime but the entry point (RVA 0x{0:X}) is not push <VBHeader>; call "
                   "ThunRTMain".format(image.entry))
    headers = [m.start() for m in re.finditer(re.escape(b"VB5!"), data)][:32]
    inside = [pos for pos in headers if pos < image.end]
    outside = [pos for pos in headers if pos >= image.end]
    overlay_header = bool(outside) and not inside
    if overlay_header:
        reasons.append("the VB header (VB5!) is only in the overlay, at file offset 0x{0:X} (image ends at 0x{1:X}): "
                       "the victim's bytes after the infector".format(outside[0], image.end))
    mapped = data[:image.end]
    markers = [marker.decode("latin-1") for marker in _DELPHI_MARKERS if marker in mapped]
    entry_code = data[max(0, entry - 0x40):entry + 0x40] if entry >= 0 else b""
    delphi_entry = bool(_DELPHI_EP.search(mapped)) and bool(markers)
    foreign = ""
    if len(markers) >= 2 or (markers and delphi_entry):
        foreign = "delphi"
        reasons.append("Delphi RTL inside the mapped image: {0}{1}".format(
            ", ".join(markers[:3]), "; Delphi entry prologue present" if delphi_entry else ""))
    if not foreign and not overlay_header:
        return None
    weight = WEIGHT_STRONG if foreign and overlay_header else WEIGHT_WEAK
    return {"claimed": "vb6", "entry_toolchain": foreign or "unknown", "entry_rva": image.entry,
            "entry_bytes": entry_code[0x40:0x50].hex() if entry_code else "", "vb_headers": headers[:8],
            "image_end": image.end, "overlay_vb_header": overlay_header, "delphi_markers": markers,
            "reasons": reasons, "weight": weight}


def finding(signal: Dict[str, Any]) -> StaticFinding:
    return StaticFinding("file_infector", "prepender / file infector: the header claims {0} but {1}".format(
        signal["claimed"].upper(), "; ".join(signal["reasons"][1:]) or signal["reasons"][0]), int(signal["weight"]),
        "entry RVA 0x{0:X}".format(signal["entry_rva"]))


def rebuild_host(data: bytes) -> List[Tuple[str, bytes, Dict[str, Any]]]:
    """[(name, victim bytes, recipe)] for every known layout that rebuilds a valid PE. Runs only recipe ops."""
    from ida_ai_malware_analyst_plugin.analysis import layers as peeler
    from ida_ai_malware_analyst_plugin.analysis import recipes
    from engine.unpack import recipe_runner

    out: List[Tuple[str, bytes, Dict[str, Any]]] = []
    for layout in LAYOUTS:
        body = int(layout["body"])
        if len(data) <= 2 * body:
            continue
        seed_at = len(data) - int(layout["seed_from_end"])
        seeds = [struct.unpack_from("<I", data, seed_at)[0]] if 0 <= seed_at <= len(data) - 4 else []
        seeds += [seed for seed in layout["seeds"] if seed not in seeds]
        source = {"kind": "concat", "ranges": [{"offset": -body}, {"offset": body, "end": -body}]}
        joined = b"".join(data[a:b] for a, b in recipe_runner.concat_ranges(data, source))
        for seed in seeds:
            recipe = {"name": "{0}_host".format(layout["name"]), "source": source,
                      "ops": [{"op": "delphi_random_xor", "seed": seed, "range": 255, "length": int(layout["head"])}]}
            parsed = recipes.parse_recipe(dict(recipe, source={"kind": "address", "address": 1 << 61, "size": len(joined)}))
            done = recipes.run_recipe(parsed, lambda address, size: joined[address - (1 << 61):address - (1 << 61) + size])
            if not done.ok:
                continue
            kind, detail = peeler.classify(done.output)
            if kind == "pe":
                out.append(("{0}_host.exe".format(layout["name"]), done.output, dict(recipe, note=layout["note"],
                                                                                    detail=detail)))
                break
    return out
