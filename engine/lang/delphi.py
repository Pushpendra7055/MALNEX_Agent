"""Delphi / C++Builder (L2 toolchain step): TPF0 forms, PACKAGEINFO units, DVCLAL edition, compiler hints.

Reads the sample copy only. Binary DFM ("TPF0") streams are parsed from the RCDATA resources and by a raw scan
(forms are also kept outside resources by some packers): form and component classes and names, event handlers
(OnClick=Button1Click ...) and string properties (captions, URLs). Every value is sample content.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

from engine.lang import LangResult
from engine.lang._bin import Image

MAX_FORMS = 200
MAX_NODES = 20000          # components + properties per form
MAX_DEPTH = 32
STRING_CAP = 300
URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>]{3,200}")

DVCLAL = {
    "23785d23b6a5f31943f3400226d111c7": "Personal / Standard",
    "a28cdf987b3c3a7926713f090f2a2517": "Professional",
    "263d4f38c28237b8f3244203179b3a83": "Enterprise",
}
VERSION_HINTS = (
    (b"Embarcadero", "Embarcadero (Delphi XE or later)"),
    (b"CodeGear", "CodeGear (Delphi 2007-2010)"),
    (b"Borland", "Borland (Delphi 7 or earlier)"),
    (b"FastMM", "FastMM memory manager"),
    (b"SOFTWARE\\Borland\\Delphi\\RTL", "Delphi RTL registry key"),
    (b"System.SysUtils", "unit-scoped RTL names (Delphi XE2 or later)"),
    (b"Vcl.Forms", "VCL (XE2+ scoped)"),
    (b"FMX.Forms", "FireMonkey"),
    (b"@System@", "mangled System unit names (C++Builder / Delphi RTL)"),
)


class _Reader:
    def __init__(self, data: bytes, pos: int, end: int) -> None:
        self.d, self.p, self.end, self.nodes = data, pos, end, 0

    def need(self, n: int) -> None:
        if n < 0 or self.p + n > self.end:
            raise ValueError("eof")

    def byte(self) -> int:
        self.need(1)
        self.p += 1
        return self.d[self.p - 1]

    def unpack(self, fmt: str):
        size = struct.calcsize(fmt)
        self.need(size)
        value = struct.unpack_from(fmt, self.d, self.p)[0]
        self.p += size
        return value

    def short(self) -> str:
        n = self.byte()
        self.need(n)
        self.p += n
        return self.d[self.p - n:self.p].decode("latin-1")

    def raw(self, n: int) -> bytes:
        self.need(n)
        self.p += n
        return self.d[self.p - n:self.p]


def _value(r: _Reader, depth: int) -> Tuple[str, Any]:
    """(kind, value) of one TValueType-prefixed value."""
    r.nodes += 1
    if depth > MAX_DEPTH or r.nodes > MAX_NODES:
        raise ValueError("too deep")
    t = r.byte()
    if t == 0:
        return "null", None
    if t == 1:                                    # vaList
        items = []
        while r.d[r.p:r.p + 1] not in (b"\x00", b""):
            items.append(_value(r, depth + 1))
        r.byte()
        return "list", items
    if t == 2:
        return "int", r.unpack("<b")
    if t == 3:
        return "int", r.unpack("<h")
    if t == 4:
        return "int", r.unpack("<i")
    if t == 5:
        r.raw(10)
        return "float", None
    if t in (6, 7):
        return ("string" if t == 6 else "ident"), r.short()
    if t in (8, 9):
        return "bool", t == 9
    if t == 10:
        n = r.unpack("<i")
        r.raw(n)
        return "binary", n
    if t == 11:
        items = []
        while True:
            name = r.short()
            if not name:
                return "set", items
            items.append(name)
            if len(items) > 1000:
                raise ValueError("set")
    if t == 12 or t == 20:
        n = r.unpack("<i")
        return "string", r.raw(n).decode("utf-8" if t == 20 else "latin-1", "replace")
    if t == 13:
        return "nil", None
    if t == 14:                                   # vaCollection
        items = []
        while r.d[r.p:r.p + 1] not in (b"\x00", b""):
            if r.d[r.p] in (2, 3, 4):
                _value(r, depth + 1)
            props = []
            _props(r, props, depth + 1)
            items.append(props)
        r.byte()
        return "collection", items
    if t in (15,):
        r.raw(4)
        return "float", None
    if t in (16, 17, 19, 21):
        r.raw(8)
        return "number", None
    if t == 18:
        n = r.unpack("<i")
        return "string", r.raw(2 * n).decode("utf-16-le", "replace")
    raise ValueError("value type {0}".format(t))


def _props(r: _Reader, out: List[Tuple[str, str, Any]], depth: int) -> None:
    while True:
        name = r.short()
        if not name:
            return
        kind, value = _value(r, depth)
        out.append((name, kind, value))


def _object(r: _Reader, depth: int, form: Dict[str, Any], parent: str) -> None:
    if depth > MAX_DEPTH:
        raise ValueError("depth")
    first = r.d[r.p] if r.p < r.end else 0
    if first & 0xF0 == 0xF0:
        flags = r.byte()
        if flags & 2:
            _value(r, depth)
    cls = r.short()
    name = r.short()
    if not cls or not re.match(r"^[A-Za-z_][\w.]*$", cls):
        raise ValueError("class")
    path = (parent + "." + name) if parent and name else (name or cls)
    form["components"].append({"class": cls, "name": name})
    props: List[Tuple[str, str, Any]] = []
    _props(r, props, depth)
    for pname, kind, value in props:
        _collect(form, path, pname, kind, value)
    while r.p < r.end and r.d[r.p] != 0:
        _object(r, depth + 1, form, name or parent)
        if len(form["components"]) > MAX_NODES:
            raise ValueError("components")
    r.byte()


def _collect(form: Dict[str, Any], owner: str, pname: str, kind: str, value: Any) -> None:
    if kind == "ident" and pname.startswith("On") and isinstance(value, str):
        form["events"].append("{0}.{1}={2}".format(owner, pname, value))
    elif kind == "string" and isinstance(value, str) and value.strip():
        if len(form["strings"]) < STRING_CAP:
            form["strings"].append({"property": "{0}.{1}".format(owner, pname), "value": value[:1000]})
    elif kind == "list" and isinstance(value, list):
        for sub_kind, sub in value[:500]:
            _collect(form, owner, pname, sub_kind, sub)
    elif kind == "collection" and isinstance(value, list):
        for item in value[:200]:
            for sname, skind, svalue in item:
                _collect(form, owner, pname + "." + sname, skind, svalue)


def parse_form(data: bytes, off: int, end: Optional[int] = None) -> Optional[Dict[str, Any]]:
    if data[off:off + 4] != b"TPF0":
        return None
    form: Dict[str, Any] = {"offset": off, "components": [], "events": [], "strings": []}
    r = _Reader(data, off + 4, min(len(data), end or len(data)))
    try:
        _object(r, 0, form, "")
        form["complete"] = True
    except (ValueError, struct.error, IndexError):
        form["complete"] = False
    if not form["components"]:
        return None
    form["class"], form["name"] = form["components"][0]["class"], form["components"][0]["name"]
    form["size"] = r.p - off
    return form


def _package_info(blob: bytes) -> Dict[str, Any]:
    """PACKAGEINFO: flags, requires (packages), contains (units). Falls back to a name scan."""
    info: Dict[str, Any] = {"requires": [], "units": []}
    try:
        flags, count = struct.unpack_from("<Ii", blob, 0)
        pos = 8
        info["flags"] = flags
        if not 0 <= count < 1000:
            raise ValueError
        for _ in range(count):
            pos += 1
            end = blob.index(b"\x00", pos)
            info["requires"].append(blob[pos:end].decode("latin-1"))
            pos = end + 1
        count = struct.unpack_from("<i", blob, pos)[0]
        pos += 4
        if not 0 <= count < 20000:
            raise ValueError
        for _ in range(count):
            pos += 2
            end = blob.index(b"\x00", pos)
            info["units"].append(blob[pos:end].decode("latin-1"))
            pos = end + 1
        good = all(re.match(r"^[A-Za-z_][\w.]{0,120}$", n) for n in info["requires"] + info["units"])
        if good and (info["units"] or info["requires"]):
            return info
    except (ValueError, struct.error, IndexError):
        pass
    names = [m.group(0).decode() for m in re.finditer(rb"[A-Za-z_][A-Za-z0-9_.]{1,80}(?=\x00)", blob[:1 << 20])]
    return {"requires": [], "units": list(dict.fromkeys(names))[:5000], "parsed": False}


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    image = Image(data)
    resources = image.rcdata()
    by_offset = {off: (name, size) for name, off, size in resources}
    offsets: List[int] = [off for name, off, size in resources if data[off:off + 4] == b"TPF0"]
    pos = 0
    for _ in range(4 * MAX_FORMS):
        pos = data.find(b"TPF0", pos)
        if pos < 0 or len(offsets) >= MAX_FORMS:
            break
        if pos not in offsets:
            offsets.append(pos)
        pos += 4
    forms = []
    for off in sorted(set(offsets))[:MAX_FORMS]:
        res = by_offset.get(off)
        form = parse_form(data, off, off + res[1] if res else None)
        if form:
            form["resource"] = res[0] if res else ""
            form["section"] = "" if res else image.section_of(off)
            forms.append(form)
    pkg = None
    dvclal = ""
    for name, off, size in resources:
        if name.upper() == "PACKAGEINFO":
            pkg = _package_info(data[off:off + min(size, 4 << 20)])
        elif name.upper() == "DVCLAL":
            dvclal = data[off:off + min(size, 16)].hex()
    hints = [what for needle, what in VERSION_HINTS if needle in data[:64 << 20]]
    if not forms and pkg is None and not dvclal and not ({"Embarcadero (Delphi XE or later)", "Borland (Delphi 7 or earlier)",
                                                          "CodeGear (Delphi 2007-2010)"} & set(hints)):
        return None
    result = LangResult("delphi")
    form_facts = []
    events: List[str] = []
    strings: List[str] = []
    urls: List[str] = []
    for form in forms:
        comps = form["components"]
        form_facts.append({"class": form["class"], "name": form["name"], "resource": form["resource"],
                           "offset": form["offset"], "section": form["section"], "complete": form["complete"],
                           "component_count": len(comps), "components": comps[:STRING_CAP],
                           "events": form["events"][:STRING_CAP], "strings": form["strings"][:STRING_CAP]})
        events += form["events"]
        for item in form["strings"]:
            urls += URL.findall(item["value"])
            strings.append(item["value"][:300])
        strings += ["{0}: {1}".format(c["name"], c["class"]) for c in comps[:500] if c["name"]]
    result.facts = {"forms": form_facts, "form_count": len(forms), "event_handlers": events[:2000],
                    "urls_in_forms": list(dict.fromkeys(urls))[:200], "packageinfo": pkg,
                    "dvclal": {"hex": dvclal, "edition": DVCLAL.get(dvclal, "unknown")} if dvclal else None,
                    "version_hints": hints}
    if forms:
        result.lines.append("{0} Delphi form(s): {1}".format(len(forms), ", ".join(
            "{0} ({1}, {2} components)".format(f["class"], f["resource"] or "offset 0x{0:x}".format(f["offset"]),
                                               len(f["components"])) for f in forms[:6])))
    if events:
        result.lines.append("{0} event handler(s), e.g. {1}".format(len(events), ", ".join(events[:6])))
    if urls:
        result.lines.append("{0} URL(s) in form properties".format(len(set(urls))))
    if pkg:
        result.lines.append("PACKAGEINFO: {0} required package(s), {1} unit(s)".format(len(pkg["requires"]), len(pkg["units"])))
    if dvclal:
        result.lines.append("DVCLAL edition: " + DVCLAL.get(dvclal, "unknown key " + dvclal))
    if hints:
        result.lines.append("compiler hints: " + "; ".join(hints))
    if pkg:
        result.strings += pkg["units"][:3000] + pkg["requires"]
    result.strings = list(dict.fromkeys(result.strings + [f["class"] for f in forms] + events[:2000] + strings[:3000]))
    if forms and image.kind == "pe" and not resources and any(not f["resource"] for f in forms):
        result.findings.append(StaticFinding("info", "Delphi form stream outside any RCDATA resource (resources "
                                             "stripped or form stored by a packer / dropper)", 0, "offset 0x{0:x}".format(
                                                 forms[0]["offset"])))
    result.next_step = ("Load in IDR (Interactive Delphi Reconstructor) or Ghidra with Dhrake/IDR symbols; start from "
                        "the form event handlers listed above (e.g. FormCreate / Timer / Button OnClick), then the "
                        "unit initialization table")
    return result
