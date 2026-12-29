"""Go (L2 toolchain step): build info, build ID, pclntab function names, garble hints, offensive dependencies.

Reads the sample copy only. Build info: the "\\xff Go buildinf:" blob (pointer format before Go 1.18, inline varint
strings after). Function names: the pclntab (magic 0xfffffffb Go1.2, 0xfffffffa Go1.16, 0xfffffff0 Go1.18,
0xfffffff1 Go1.20+).
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

from engine.lang import LangResult
from engine.lang._bin import Image

BUILDINFO_MAGIC = b"\xff Go buildinf:"
PCLN_MAGICS = {b"\xfb\xff\xff\xff": "1.2", b"\xfa\xff\xff\xff": "1.16", b"\xf0\xff\xff\xff": "1.18", b"\xf1\xff\xff\xff": "1.20"}
MAX_FUNCS = 400000
LIST_CAP = 300

#: top-level standard library packages (first path element); anything else without a dot is suspect for garble
STD_TOP = set("""archive bufio builtin bytes cmp compress container context crypto database debug embed encoding errors
expvar flag fmt go hash html image index internal io iter log maps math mime net os path plugin reflect regexp runtime
slices sort strconv strings structs sync syscall testing text time unicode unique unsafe weak vendor main type gclinkname
setgcpercent""".split())

#: (substring of module / package path, weight, what it is)
OFFENSIVE = (
    ("github.com/bishopfox/sliver", 8, "Sliver C2 framework"),
    ("github.com/ne0nd0g/merlin", 8, "Merlin C2 framework"),
    ("github.com/c-sto/bananaphone", 6, "BananaPhone direct syscalls"),
    ("github.com/binject", 5, "Binject (PE/shellcode injection libraries)"),
    ("github.com/ne0nd0g/go-clr", 5, "go-clr (in-process CLR hosting)"),
    ("github.com/ne0nd0g/go-shellcode", 6, "go-shellcode (shellcode runners)"),
    ("github.com/brimstone/go-shellcode", 6, "go-shellcode runner"),
    ("github.com/f1zm0/acheron", 6, "Acheron indirect syscalls"),
    ("github.com/timwhitez/doge-", 5, "Doge-* evasion libraries"),
    ("github.com/praetorian-inc/goffloader", 5, "goffloader (BOF / PE loader)"),
    ("github.com/lesnuages/hershell", 6, "hershell reverse shell"),
    ("github.com/jpillora/chisel", 5, "chisel TCP/UDP tunnel"),
    ("github.com/nicocha30/ligolo", 5, "ligolo-ng tunnel"),
    ("github.com/sysdream/ligolo", 5, "ligolo tunnel"),
    ("github.com/fatedier/frp", 4, "frp reverse proxy (often abused for tunnels)"),
    ("gonnect", 4, "gonnect"),
    ("github.com/kbinani/screenshot", 3, "screen capture"),
    ("github.com/vova616/screenshot", 3, "screen capture"),
    ("github.com/moutend/go-hook", 4, "low-level keyboard / mouse hooks"),
    ("github.com/kindlyfire/go-keylogger", 5, "keylogger"),
    ("github.com/atotto/clipboard", 1, "clipboard access"),
    ("github.com/armon/go-socks5", 2, "SOCKS5 server"),
    ("github.com/hashicorp/yamux", 1, "stream multiplexer (common in tunnels / C2)"),
    ("github.com/amenzhinsky/go-memexec", 5, "in-memory executable runner"),
    ("github.com/awgh/rawreader", 4, "raw process-memory reader (Binject family)"),
    ("github.com/salukikit", 5, "Saluki offensive tooling"),
    ("github.com/redcode-labs", 5, "offensive library"),
    ("github.com/d00mfist", 4, "offensive library"),
    ("github.com/scriptkid", 3, "offensive library"),
)


def _varint(data: bytes, pos: int) -> Tuple[int, int]:
    value = shift = 0
    for _ in range(10):
        if pos >= len(data):
            return -1, pos
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    return -1, pos


def _strip_modinfo(raw: bytes) -> str:
    if len(raw) >= 33 and raw[-17:-16] == b"\n":
        raw = raw[16:-16]
    return raw.decode("utf-8", "replace")


def _buildinfo(data: bytes, image: Image) -> Optional[Dict[str, Any]]:
    off = data.find(BUILDINFO_MAGIC)
    while off >= 0 and off % 16:
        off = data.find(BUILDINFO_MAGIC, off + 1)
    if off < 0 or off + 32 > len(data):
        return None
    ptr_size, flags = data[off + 14], data[off + 15]
    info: Dict[str, Any] = {"offset": off}
    if flags & 2:
        pos = off + 32
        n, pos = _varint(data, pos)
        if n < 0 or n > 256:
            return info
        version = data[pos:pos + n].decode("utf-8", "replace")
        pos += n
        n, pos = _varint(data, pos)
        modinfo = _strip_modinfo(data[pos:pos + n]) if 0 <= n < 1 << 22 else ""
        info["format"] = "inline (Go 1.18+)"
    else:
        if ptr_size not in (4, 8):
            return info
        e = ">" if flags & 1 else "<"
        fmt = e + ("Q" if ptr_size == 8 else "I")

        def read_string(at: int) -> bytes:
            try:
                ptr = struct.unpack_from(fmt, data, at)[0]
                hdr = image.va_to_off(ptr)
                if hdr < 0:
                    return b""
                sptr, slen = struct.unpack_from(e + ("QQ" if ptr_size == 8 else "II"), data, hdr)
                soff = image.va_to_off(sptr)
                if soff < 0 or slen > 1 << 22:
                    return b""
                return data[soff:soff + slen]
            except struct.error:
                return b""

        version = read_string(off + 16).decode("utf-8", "replace")
        modinfo = _strip_modinfo(read_string(off + 16 + ptr_size))
        info["format"] = "pointer (before Go 1.18)"
    info["go_version"] = version if version.startswith("go") or version.startswith("devel") else version[:40]
    deps: List[Dict[str, str]] = []
    settings: Dict[str, str] = {}
    for line in modinfo.splitlines()[:5000]:
        parts = line.split("\t")
        if parts[0] == "path" and len(parts) > 1:
            info["path"] = parts[1]
        elif parts[0] == "mod" and len(parts) > 1:
            info["main_module"] = {"path": parts[1], "version": parts[2] if len(parts) > 2 else ""}
        elif parts[0] == "dep" and len(parts) > 1:
            deps.append({"path": parts[1], "version": parts[2] if len(parts) > 2 else ""})
        elif parts[0] == "=>" and len(parts) > 1 and deps:
            deps[-1]["replaced_by"] = " ".join(parts[1:3])
        elif parts[0] == "build" and len(parts) > 1 and "=" in parts[1]:
            key, _, value = parts[1].partition("=")
            settings[key] = value[:500]
    info["deps"] = deps
    info["settings"] = settings
    return info


def _build_id(data: bytes) -> str:
    pos = data.find(b'Go build ID: "')
    if pos < 0:
        return ""
    end = data.find(b'"', pos + 14, pos + 14 + 300)
    value = data[pos + 14:end] if end > 0 else b""
    return value.decode("latin-1") if all(32 < c < 127 for c in value) else ""


def _pclntab(data: bytes, image: Image) -> Optional[Dict[str, Any]]:
    """Locate and read the pclntab: returns {version, offset, names}."""
    candidates: List[int] = []
    sec = image.section(".gopclntab")
    if sec and sec["rsize"]:
        candidates.append(sec["off"])
    for magic in PCLN_MAGICS:
        start = 0
        for _ in range(64):
            pos = data.find(magic, start)
            if pos < 0:
                break
            start = pos + 1
            if data[pos + 4:pos + 6] == b"\x00\x00" and data[pos + 6] in (1, 2, 4) and data[pos + 7] in (4, 8):
                candidates.append(pos)
    for pos in candidates:
        result = _read_pcln(data, pos)
        if result and result["names"]:
            return result
    return None


def _read_pcln(data: bytes, pos: int) -> Optional[Dict[str, Any]]:
    magic = data[pos:pos + 4]
    version = PCLN_MAGICS.get(magic)
    if not version or pos + 8 > len(data):
        return None
    ptr = data[pos + 7]
    if ptr not in (4, 8):
        return None
    u = "<Q" if ptr == 8 else "<I"
    names: List[str] = []
    try:
        def word(i: int) -> int:
            return struct.unpack_from(u, data, pos + 8 + i * ptr)[0]

        if version == "1.2":
            nfunc = word(0)
            if not 0 < nfunc < MAX_FUNCS:
                return None
            table = pos + 8 + ptr
            for i in range(nfunc):
                funcoff = struct.unpack_from(u, data, table + (2 * i + 1) * ptr)[0]
                nameoff = struct.unpack_from("<i", data, pos + funcoff + ptr)[0]
                name = _name_at(data, pos + nameoff)
                if name:
                    names.append(name)
        else:
            nfunc = word(0)
            if not 0 < nfunc < MAX_FUNCS:
                return None
            name_idx, cu_idx = (2, 3) if version == "1.16" else (3, 4)
            funcname, cu = word(name_idx), word(cu_idx)
            if not 0 < funcname < cu or pos + cu > len(data) or cu - funcname > 64 << 20:
                return None
            region = data[pos + funcname:pos + cu]
            for raw in region.split(b"\x00"):
                if raw and len(names) < MAX_FUNCS:
                    try:
                        names.append(raw.decode("utf-8"))
                    except UnicodeDecodeError:
                        continue
    except struct.error:
        pass
    good = sum(1 for n in names[:200] if re.match(r"^[\w./*()\[\]{},:;\-$·<>\"' ]+$", n))
    if not names or good < min(len(names[:200]), 200) * 0.6:
        return None
    return {"version": version, "offset": pos, "names": names}


def function_entries(data: bytes, image: Optional[Image] = None) -> List[Tuple[int, str]]:
    """``(entry VA, name)`` of every function in the pclntab's function table (used by engine.analysis.libid).

    Go 1.18+: functab of {entryoff u32, funcoff u32} relative to pcHeader.textStart; Go 1.2 / 1.16: {entry, funcoff}
    pointer pairs. The name comes from the _func record's nameOff. Empty when no pclntab validates."""
    image = image or Image(data)
    pcln = _pclntab(data, image)
    if not pcln:
        return []
    pos, version = pcln["offset"], pcln["version"]
    ptr = data[pos + 7]
    u = "<Q" if ptr == 8 else "<I"
    out: List[Tuple[int, str]] = []
    try:
        def word(i: int) -> int:
            return struct.unpack_from(u, data, pos + 8 + i * ptr)[0]

        nfunc = word(0)
        if not 0 < nfunc < MAX_FUNCS:
            return []
        if version == "1.2":
            table = pos + 8 + ptr
            for i in range(nfunc):
                entry, funcoff = struct.unpack_from(u + u[1:], data, table + 2 * i * ptr)
                nameoff = struct.unpack_from("<i", data, pos + funcoff + ptr)[0]
                out.append((entry, _name_at(data, pos + nameoff)))
        elif version == "1.16":
            funcname, table = word(2), pos + word(6)
            for i in range(nfunc):
                entry, funcoff = struct.unpack_from(u + u[1:], data, table + 2 * i * ptr)
                nameoff = struct.unpack_from("<i", data, table + funcoff + ptr)[0]
                out.append((entry, _name_at(data, pos + funcname + nameoff)))
        else:
            text, funcname, table = word(2), word(3), pos + word(7)
            if not text and image.kind == "pe" and image.section(".text"):
                text = image.image_base + image.section(".text")["va"]   # PIE build: runtime.text is .text's start
            for i in range(nfunc):
                entryoff, funcoff = struct.unpack_from("<II", data, table + 8 * i)
                nameoff = struct.unpack_from("<i", data, table + funcoff + 4)[0]
                out.append((text + entryoff, _name_at(data, pos + funcname + nameoff)))
    except struct.error:
        pass
    return [(entry, name) for entry, name in out if name]


def _name_at(data: bytes, off: int) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + 1024)
    try:
        return data[off:end].decode("utf-8") if end > off else ""
    except UnicodeDecodeError:
        return ""


def package_of(func: str) -> str:
    """'github.com/a/b.(*T).M' -> 'github.com/a/b'; 'main.main' -> 'main'."""
    if func.startswith(("type:", "go:", "type.", "go.")):
        return ""
    head = func.split("[", 1)[0]
    slash = head.rfind("/")
    dot = head.find(".", slash + 1)
    return head[:dot] if dot > 0 else ""


def _is_std(pkg: str) -> bool:
    first = pkg.split("/", 1)[0]
    return "." not in first and first in STD_TOP


def _hashed(pkg: str) -> bool:
    """Package names garble produces: one short path element, mixed letters/digits, not a known std package."""
    if "/" in pkg or "." in pkg or pkg in STD_TOP:
        return False
    return bool(re.match(r"^[A-Za-z0-9_]{5,16}$", pkg)) and bool(re.search(r"\d", pkg) or re.search(r"[a-z][A-Z]", pkg))


def extract(data: bytes, case: Path, facts: Dict[str, Any]) -> Optional[LangResult]:
    image = Image(data)
    info = _buildinfo(data, image)
    build_id = _build_id(data)
    pcln = _pclntab(data, image)
    if not info and not pcln and not build_id:
        return None
    result = LangResult("go")
    out: Dict[str, Any] = {}
    if info:
        out["buildinfo"] = info
    if build_id:
        out["build_id"] = build_id

    names = pcln["names"] if pcln else []
    packages: Dict[str, int] = {}
    main_funcs: List[str] = []
    for name in names:
        pkg = package_of(name)
        if not pkg:
            continue
        if pkg == "main":
            main_funcs.append(name)
        if not _is_std(pkg):
            packages[pkg] = packages.get(pkg, 0) + 1
    third = sorted((p for p in packages if p != "main"), key=lambda p: -packages[p])
    if pcln:
        out["pclntab"] = {"version": "Go" + pcln["version"] + "+", "offset": pcln["offset"], "functions": len(names),
                          "main_functions": main_funcs[:LIST_CAP], "main_function_count": len(main_funcs),
                          "non_std_packages": [{"package": p, "functions": packages[p]} for p in third[:LIST_CAP]],
                          "non_std_package_count": len(third)}

    # garble
    reasons: List[str] = []
    hashed = [p for p in third if _hashed(p)]
    if pcln and len(hashed) >= 3 and len(hashed) >= 0.3 * max(1, len(third)):
        reasons.append("{0} package names look hashed (e.g. {1})".format(len(hashed), ", ".join(hashed[:3])))
    if pcln and not info:
        reasons.append("pclntab present but no build info blob")
    if info and not info.get("deps") and not info.get("main_module") and not info.get("settings"):
        reasons.append("build info has no module or build-setting lines")
    if pcln and names and not main_funcs and hashed:
        reasons.append("no main.* function names")
    garble = bool(hashed and len(reasons) >= 1) or len(reasons) >= 2
    out["garble"] = {"suspected": garble, "reasons": reasons}
    result.facts = out

    # lines
    if info:
        settings = info.get("settings", {})
        target = "{0}/{1}".format(settings.get("GOOS", "?"), settings.get("GOARCH", "?")) if settings else ""
        main = (info.get("main_module") or {}).get("path") or info.get("path") or "?"
        result.lines.append("Go {0} {1}, main module {2}, {3} dependency module(s)".format(
            info.get("go_version", "?"), target, main, len(info.get("deps", []))).replace("  ", " "))
        flags = [k + "=" + settings[k] for k in ("-ldflags", "-tags", "-trimpath", "CGO_ENABLED", "vcs", "vcs.revision",
                                                  "vcs.time", "-buildmode") if k in settings]
        if flags:
            result.lines.append("build settings: " + "; ".join(flags)[:400])
    if build_id:
        result.lines.append("Go build ID " + build_id[:120])
    if pcln:
        result.lines.append("pclntab {0}: {1} functions, {2} main.*, {3} non-std package(s)".format(
            out["pclntab"]["version"], len(names), len(main_funcs), len(third)))
    if garble:
        result.lines.append("garble obfuscation suspected: " + "; ".join(reasons))

    # findings
    paths = [d["path"] for d in (info or {}).get("deps", [])] + third
    seen = set()
    for needle, weight, what in OFFENSIVE:
        hits = sorted({p for p in paths if needle in p.lower()})
        if hits and needle not in seen:
            seen.add(needle)
            result.findings.append(StaticFinding("offensive_dependency", "Go module {0}: {1}".format(hits[0], what),
                                                 weight, "go buildinfo/pclntab"))
    if garble:
        result.findings.append(StaticFinding("obfuscation", "Go binary obfuscated with garble (or stripped build info): "
                                             + "; ".join(reasons), 2, "go pclntab"))

    # evidence strings
    strings: List[str] = []
    if info:
        strings += [info.get("path", ""), (info.get("main_module") or {}).get("path", "")]
        strings += ["{0} {1}".format(d["path"], d["version"]) for d in info.get("deps", [])]
        strings += ["{0}={1}".format(k, v) for k, v in info.get("settings", {}).items()]
    strings += main_funcs[:2000] + third[:2000]
    strings += [n for n in names if package_of(n) in packages and package_of(n) != "main"][:3000]
    result.strings = [s for s in dict.fromkeys(strings) if s]
    result.next_step = ("Ghidra 12 Go analyzer recovers names/types; read main.* functions first"
                        + (" (garble: names are hashed, follow main.main and the imported non-std packages by "
                           "structure)" if garble else ""))
    return result
