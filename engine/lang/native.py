"""Native C / C++ (MSVC, MinGW/GCC) L2 toolchain step: Rich header, PDB path, MinGW/GCC markers, C++ RTTI names.

Reads the sample copy only. Rich header: decoded entries (product id, build, count), the Visual Studio versions they
imply and the checksum check (a wrong checksum means the header was edited or transplanted). Compile timestamp is
checked against the newest toolset in the Rich header. PDB paths are reported with the user-folder name elided.
"""

from __future__ import annotations

import re
import struct
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

from engine.lang import LangResult
from engine.lang._bin import Image, cstring, elide_user

MAX_SCAN = 64 * 1024 * 1024
LIST_CAP = 400

#: VS2015+ product ids (shared by VS2015/2017/2019/2022; the build number tells them apart)
PRODUCTS = {0x0000: "Unknown", 0x0001: "Import0 (imported functions)", 0x00FF: "Cvtres (resources)",
            0x0100: "Implib", 0x0101: "Export", 0x0102: "Linker", 0x0103: "Masm", 0x0104: "Utc C", 0x0105: "Utc C++",
            0x0106: "Utc CVTCIL C", 0x0107: "Utc CVTCIL C++", 0x0108: "Utc LTCG C", 0x0109: "Utc LTCG C++",
            0x010A: "Utc LTCG MSIL", 0x010B: "Utc POGO_I C", 0x010C: "Utc POGO_I C++", 0x010D: "Utc POGO_O C",
            0x010E: "Utc POGO_O C++"}
#: (first build, Visual Studio version, approximate release date) for VS2015+ toolsets
VS_BUILDS = ((23026, "VS2015", "2015-07-20"), (24210, "VS2015 Update 3", "2016-06-27"),
             (25017, "VS2017 15.0", "2017-03-07"), (25506, "VS2017 15.3", "2017-08-14"),
             (26128, "VS2017 15.5", "2017-12-04"), (26706, "VS2017 15.7", "2018-05-07"),
             (27023, "VS2017 15.8", "2018-08-14"), (27508, "VS2019 16.0", "2019-04-02"),
             (28105, "VS2019 16.4", "2019-12-03"), (29110, "VS2019 16.7", "2020-08-05"),
             (29333, "VS2019 16.8", "2020-11-10"), (30133, "VS2019 16.11", "2021-08-10"),
             (30705, "VS2022 17.0", "2021-11-08"), (31104, "VS2022 17.2", "2022-05-10"),
             (32215, "VS2022 17.4", "2022-11-08"), (33130, "VS2022 17.6", "2023-05-16"),
             (33519, "VS2022 17.8", "2023-11-14"), (34120, "VS2022 17.10", "2024-05-21"),
             (34808, "VS2022 17.12", "2024-11-12"), (35207, "VS2022 17.14", "2025-05-13"))
OLD_BUILDS = {8168: "VS6", 8447: "VS6 SP5", 8804: "VS6 SP6", 9466: "VS2002", 9955: "VS2002 SP1", 3077: "VS2003",
              4035: "VS2003", 6030: "VS2003 SP1", 50727: "VS2005 / VS2012", 21022: "VS2008", 30729: "VS2008 SP1",
              30319: "VS2010", 40219: "VS2010 SP1", 51106: "VS2012", 60315: "VS2012 U2", 60610: "VS2012 U3",
              61030: "VS2012 U4", 21005: "VS2013", 30501: "VS2013 U2", 31101: "VS2013 U4", 40629: "VS2013 U5"}

MINGW = (b"Mingw-w64 runtime failure", b"Mingw runtime failure", b"__mingw_", b"_pei386_runtime_relocator",
         b"Unknown pseudo relocation protocol version", b"libgcc", b"libstdc++", b"libwinpthread", b"__gxx_personality",
         b"_Unwind_Resume", b"__gcc_register_frame", b"cygwin1.dll", b"msys-2.0.dll", b"__cxa_throw")
GCC = re.compile(rb"GCC: \(([^)\x00]{1,80})\) ([0-9][0-9A-Za-z.\- ]{1,40})")
MSVC_RTTI = re.compile(rb"\.\?A[VU]([A-Za-z0-9_@?$<>]{1,400}?)@@\x00")
ITANIUM = re.compile(rb"(?<=\x00)(N?(?:[1-9][0-9]{0,2}[A-Za-z_][A-Za-z0-9_]*)+E?)(?=\x00)")
STD_NS = ("std", "Concurrency", "ATL", "stdext", "Platform", "Microsoft", "wil", "winrt", "_com_error", "type_info",
          "boost", "Json", "nlohmann", "fmt", "google", "absl", "__non_rtti_object", "bad_", "exception", "ios_base",
          "CException", "CObject", "CCmdTarget", "CWnd", "CWinApp", "CWinThread", "CDialog", "CFile", "CArchive",
          "CSimpleException", "CMemoryException", "CNotSupportedException", "CInvalidArgException", "CDC",
          "CGdiObject", "CMenu", "CFrameWnd", "CDocument", "CView", "COleException", "CUserException",
          "CResourceException", "CArchiveException", "CFileException", "CAtl", "CComObject", "CComModule",
          "__cxxabiv1", "St", "Sa", "Ss")
SUSPICIOUS_PDB = ("stealer", "keylog", "rootkit", "ransom", "backdoor", "shellcode", "inject", "payload", "crypter",
                  "loader", "dropper", "botnet", "exploit", "bypass", "malware", "rat", "trojan", "spy", "grabber",
                  "miner", "hollow", "uac", "privesc", "evasion", "beacon", "implant", "stager")


def _rol(value: int, count: int) -> int:
    count &= 31
    value &= 0xFFFFFFFF
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def _vs_name(prodid: int, build: int) -> str:
    if prodid >= 0x00FF or build >= 23000 and build not in OLD_BUILDS:
        name = ""
        for first, label, _date in VS_BUILDS:
            if build >= first:
                name = label
        return name or "VS2015+"
    if build == 50727:
        return "VS2012" if prodid >= 0xAA else "VS2005"
    return OLD_BUILDS.get(build, "")


def _vs_date(build: int) -> str:
    date = ""
    for first, _label, when in VS_BUILDS:
        if build >= first:
            date = when
    return date


def rich_header(data: bytes, image: Image) -> Optional[Dict[str, Any]]:
    limit = image.e_lfanew or min(len(data), 0x400)
    rich = data.find(b"Rich", 0x40, limit)
    if rich < 0 or rich + 8 > len(data):
        return None
    key = struct.unpack_from("<I", data, rich + 4)[0]
    dans = -1
    pos = rich - 4
    while pos >= 0x40:
        if struct.unpack_from("<I", data, pos)[0] ^ key == 0x536E6144:     # "DanS"
            dans = pos
            break
        pos -= 4
    if dans < 0:
        return {"key": "{0:08x}".format(key), "valid": False}
    entries = []
    for off in range(dans + 16, rich, 8):
        comp, count = struct.unpack_from("<II", data, off)
        comp ^= key
        count ^= key
        entries.append((comp, count))
    csum = dans
    for i in range(dans):
        if 0x3C <= i < 0x40:
            continue
        csum = (csum + _rol(data[i], i)) & 0xFFFFFFFF
    for comp, count in entries:
        csum = (csum + _rol(comp, count)) & 0xFFFFFFFF
    decoded = []
    for comp, count in entries[:200]:
        prodid, build = comp >> 16, comp & 0xFFFF
        decoded.append({"prodid": prodid, "build": build, "count": count,
                        "product": PRODUCTS.get(prodid, "prodid 0x{0:04x}".format(prodid)) if prodid >= 0xFF or prodid < 2
                        else "prodid 0x{0:04x}".format(prodid), "vs": _vs_name(prodid, build)})
    return {"offset": dans, "key": "{0:08x}".format(key), "checksum": "{0:08x}".format(csum),
            "checksum_ok": csum == key, "entries": decoded, "valid": True}


def pdb_info(data: bytes, image: Image) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    rva, size = image.data_dir(6)
    off = image.rva_to_off(rva) if rva else -1
    seen = set()
    if off >= 0:
        for i in range(min(size // 28, 32)):
            e = off + 28 * i
            if e + 28 > len(data):
                break
            dtype, dsize, _addr, praw = struct.unpack_from("<I I I I", data, e + 12)
            if dtype == 16:
                out.append({"type": "repro"})
            if dtype != 2 or not 0 < praw < len(data):
                continue
            out += _codeview(data, praw, seen)
    if not any("path" in item for item in out):
        pos = 0
        for _ in range(16):
            pos = data.find(b"RSDS", pos)
            if pos < 0:
                break
            out += _codeview(data, pos, seen)
            pos += 4
    return out


def _codeview(data: bytes, off: int, seen: set) -> List[Dict[str, Any]]:
    sig = data[off:off + 4]
    if sig == b"RSDS":
        guid = data[off + 4:off + 20]
        age = struct.unpack_from("<I", data, off + 20)[0] if off + 24 <= len(data) else 0
        raw = cstring(data, off + 24, 520)
    elif sig == b"NB10":
        guid, age = b"", 0
        raw = cstring(data, off + 16, 520)
    else:
        return []
    if not raw or not raw.lower().endswith(b".pdb") or raw in seen:
        return []
    seen.add(raw)
    path = raw.decode("utf-8", "replace")
    clean, user = elide_user(path)
    item: Dict[str, Any] = {"type": sig.decode(), "path": clean, "user_folder": user, "age": age}
    if len(guid) == 16:
        a, b, c = struct.unpack_from("<IHH", guid)
        item["guid"] = "{0:08X}-{1:04X}-{2:04X}-{3}-{4}".format(a, b, c, guid[8:10].hex().upper(), guid[10:].hex().upper())
    return [item]


def _msvc_class(raw: str) -> str:
    """'.?AVBar@foo@@' body 'Bar@foo' -> 'foo::Bar'; templates keep the mangled form behind their outer namespace."""
    if raw.startswith("?$") or "?$" in raw:
        outer = [p for p in raw.split("@") if p]
        ns = outer[-1] if len(outer) > 1 and re.match(r"^[A-Za-z_]\w*$", outer[-1]) else ""
        return (ns + "::" if ns else "") + raw
    parts = ["(anon)" if re.match(r"^\?A0x[0-9a-f]+$", p) else p for p in raw.split("@") if p]
    return "::".join(reversed(parts))


def _itanium(raw: str) -> str:
    """'N3foo3BarE' -> 'foo::Bar'; '7MyClass' -> 'MyClass'; '' when it does not consume exactly."""
    body = raw[1:-1] if raw.startswith("N") and raw.endswith("E") else raw
    if raw.startswith("N") != raw.endswith("E"):
        return ""
    parts, i = [], 0
    while i < len(body):
        m = re.match(r"[1-9][0-9]{0,2}", body[i:])
        if not m:
            return ""
        n = int(m.group(0))
        i += len(m.group(0))
        name = body[i:i + n]
        if len(name) != n or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            return ""
        parts.append(name)
        i += n
    if not parts or len(parts) == 1 and len(parts[0]) < 4:
        return ""
    return "::".join(parts)


def _is_std(name: str) -> bool:
    """Library / compiler-generated class (std, boost, MFC, ATL, WinRT, lambdas): not author code."""
    if name.startswith("<lambda_") or "::<lambda_" in name:
        return True
    first = re.split(r"::|@", name, 1)[0]
    return first in STD_NS or first.startswith(STD_NS) or first.startswith("_")


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    image = Image(data)
    if image.kind != "pe":
        return None
    head = data[:MAX_SCAN]
    result = LangResult("native")
    out: Dict[str, Any] = {"timestamp": image.timestamp, "linker_version": "{0}.{1}".format(*image.linker)}
    if image.timestamp:
        out["timestamp_utc"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(image.timestamp))

    pdbs = pdb_info(data, image)
    repro = any(p.get("type") == "repro" for p in pdbs)
    rich = rich_header(data, image)
    out["rich"] = rich
    if rich and rich.get("valid"):
        builds = [e for e in rich["entries"] if e["prodid"] > 1 and e["build"]]
        versions = sorted({e["vs"] for e in builds if e["vs"]})
        linkers = [e for e in builds if e["product"] == "Linker"]
        out["rich_toolsets"] = versions
        result.lines.append("Rich header: {0} entries, toolsets {1}, checksum {2}".format(
            len(rich["entries"]), ", ".join(versions) or "unknown", "ok" if rich["checksum_ok"] else "MISMATCH"))
        if not rich["checksum_ok"]:
            result.findings.append(StaticFinding("rich_tamper", "Rich header checksum mismatch (key {0}, computed {1}): "
                                                 "the header was edited or copied from another file".format(
                                                     rich["key"], rich["checksum"]), 6, "offset 0x{0:x}".format(rich["offset"])))
        if linkers and image.linker[0] and builds:
            newest = max(e["build"] for e in linkers)
            if newest >= 23026 and image.linker[0] != 14:
                result.findings.append(StaticFinding("rich_tamper", "Rich header names a VS2015+ linker (build {0}) but the "
                                                     "optional header says linker {1}.{2}".format(newest, *image.linker),
                                                     3, "optional header"))
        newest_build = max((e["build"] for e in builds if e["prodid"] >= 0xFF), default=0)
        released = _vs_date(newest_build) if newest_build else ""
        if released and image.timestamp and not repro:
            stamp = time.strftime("%Y-%m-%d", time.gmtime(image.timestamp))
            if stamp < released:
                result.findings.append(StaticFinding(
                    "timestamp", "compile timestamp {0} predates the newest toolset in the Rich header ({1}, ~{2}): "
                    "timestamp forged or Rich header transplanted".format(stamp, _vs_name(0xFF, newest_build), released),
                    2, "file header"))
    elif rich:
        result.lines.append("Rich header present but not decodable (no DanS marker)")
        result.findings.append(StaticFinding("rich_tamper", "Rich marker without a valid DanS start", 3, "DOS stub"))
    out["pdb"] = [p for p in pdbs if "path" in p]
    out["reproducible_build"] = any(p.get("type") == "repro" for p in pdbs)
    for item in out["pdb"]:
        result.lines.append("PDB {0}{1}".format(item["path"][:200], " (user folder in path)" if item["user_folder"] else ""))
        words = set(re.split(r"[^a-z0-9]+", item["path"].lower()))
        hits = sorted(w for w in SUSPICIOUS_PDB if w in words or len(w) > 4 and w in item["path"].lower())
        if hits:
            result.findings.append(StaticFinding("pdb_path", "PDB path contains {0}: {1}".format(
                ", ".join(hits[:4]), item["path"][:200]), 4, "debug directory"))

    # MinGW / GCC
    markers = [m.decode() for m in MINGW if m in head]
    gcc = sorted({"{0} {1}".format(m.group(1).decode("latin-1"), m.group(2).decode("latin-1").strip())
                  for m in GCC.finditer(head)})[:50]
    out["mingw"] = {"markers": markers, "gcc_versions": gcc}
    if markers or gcc:
        result.lines.append("GCC/MinGW: {0}{1}".format(", ".join(markers[:6]),
                                                       ("; GCC " + ", ".join(gcc[:3])) if gcc else ""))

    # C++ RTTI
    msvc = []
    for i, m in enumerate(MSVC_RTTI.finditer(head)):
        if i > 50000:
            break
        name = _msvc_class(m.group(1).decode("latin-1"))
        if name not in msvc:
            msvc.append(name)
    gnu = []
    if markers or gcc:
        for i, m in enumerate(ITANIUM.finditer(head)):
            if i > 200000:
                break
            name = _itanium(m.group(1).decode("latin-1"))
            if name and name not in gnu:
                gnu.append(name)
    classes = msvc + [n for n in gnu if n not in msvc]
    user = [n for n in classes if not _is_std(n)]
    out["rtti"] = {"msvc_type_descriptors": len(msvc), "itanium_typeinfo_names": len(gnu), "classes": classes[:LIST_CAP],
                   "user_classes": user[:LIST_CAP], "user_class_count": len(user)}
    if classes:
        result.lines.append("C++ RTTI: {0} class name(s), {1} outside std/MFC/ATL{2}".format(
            len(classes), len(user), (", e.g. " + ", ".join(user[:6])) if user else ""))
    result.facts = out
    result.toolchain = "mingw" if (markers or gcc) and not (rich and rich.get("valid")) else "msvc"
    if not result.lines and not result.findings:
        return None
    result.strings = list(dict.fromkeys(user[:3000] + [p["path"] for p in out["pdb"]] + gcc + classes[:1000]))
    result.next_step = ("Ghidra: apply RTTI (RecoverClassesFromRTTIScript / MSVC RTTI analyzer) so vtables carry the "
                        "class names above; start from the user classes' vtables and WinMain/main after the CRT start; "
                        "look for stack-built strings (FLOSS-style) in functions with long mov-imm sequences")
    return result
