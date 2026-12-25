"""Office documents and RTF: macro source through olevba, plus relationships, DDE fields and embedded objects."""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field
from html import unescape
from typing import Dict, List, Tuple

MAX_MACRO_BYTES = 8 * 1024 * 1024
MAX_PART = 32 * 1024 * 1024
MAX_PARTS = 2000


@dataclass
class Office:
    macros: List[Tuple[str, str]] = field(default_factory=list)          # (module, source)
    xlm: List[Tuple[str, str]] = field(default_factory=list)             # (sheet, formulas)
    external: List[Tuple[str, str]] = field(default_factory=list)        # (relationship type, target)
    dde: List[Tuple[str, str]] = field(default_factory=list)             # (part, field text)
    objects: List[Tuple[str, bytes]] = field(default_factory=list)       # (name, embedded data)
    traits: Dict[str, str] = field(default_factory=dict)                 # trait -> location
    encrypted: bool = False
    text: str = ""                                                       # visible document text (capped)
    notes: List[str] = field(default_factory=list)


def _macros(data: bytes, office: Office) -> None:
    import logging

    from oletools.olevba import VBA_Parser

    logging.getLogger("olevba").setLevel(logging.CRITICAL)
    parser = None
    try:
        parser = VBA_Parser("sample", data=data)
        total = 0
        if parser.detect_vba_macros():
            for _file, stream, module, code in parser.extract_macros():
                source = code if isinstance(code, str) else code.decode("latin-1", "replace")
                body = "\n".join(line for line in source.splitlines() if not line.startswith("Attribute "))
                if not body.strip():
                    continue
                total += len(body)
                if total > MAX_MACRO_BYTES:
                    office.notes.append("macro source limit reached")
                    break
                (office.xlm if "xlm" in str(module).lower() or "xlm" in str(stream).lower() else office.macros).append(
                    (str(module or stream), body))
    except Exception as exc:  # olevba raises many types on damaged documents
        office.notes.append("olevba: {0}".format(str(exc)[:120]))
    finally:
        if parser is not None:
            try:
                parser.close()
            except Exception:
                pass


def ole_package(data: bytes) -> List[Tuple[str, bytes]]:
    """Files inside ``Ole10Native`` streams (what the user sees as an embedded icon)."""
    import olefile

    output = []
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            for entry in ole.listdir()[:MAX_PARTS]:
                if entry[-1].lower() != "\x01ole10native":
                    continue
                blob = ole.openstream(entry).read(MAX_PART)
                names, position = [], 6
                for _ in range(2):
                    end = blob.find(b"\0", position)
                    names.append(blob[position:end].decode("latin-1") if end > 0 else "")
                    position = end + 1
                position += 4
                size = int.from_bytes(blob[position:position + 4], "little")
                position += 4 + size
                size = int.from_bytes(blob[position:position + 4], "little")
                content = blob[position + 4:position + 4 + size]
                output.append((re.split(r"[\\/]", names[0])[-1] or "object", content))
    except Exception:
        return output
    return output


def _fields(xml: str) -> str:
    """Field instructions; Word may split one instruction over many runs."""
    return unescape("".join(re.findall(r"<w:instrText[^>]{0,2000}>([^<]*)</w:instrText>", xml)) + " " + " ".join(
        re.findall(r"w:instr=\"([^\"]{1,2000})\"", xml)))


def parse_ooxml(data: bytes) -> Office:
    office = Office()
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist()[:MAX_PARTS]:
            name = info.filename
            low = name.lower()
            if info.file_size > MAX_PART or total > 4 * MAX_PART or (info.file_size > 1 << 20 and info.file_size > 1000 * max(1, info.compress_size)):
                office.notes.append("part skipped (size limit): " + name[:80])
                continue
            try:
                blob = archive.read(info)
            except Exception as exc:
                office.notes.append("part unreadable: {0} ({1})".format(name[:60], str(exc)[:60]))
                continue
            total += len(blob)
            if low.endswith(".rels"):
                for tag in re.findall(r"<Relationship\b[^>]{1,8000}>", blob.decode("utf-8", "replace")):
                    if re.search(r"TargetMode\s*=\s*[\"']External", tag, re.I):
                        kind = re.search(r"Type\s*=\s*[\"']([^\"']+)", tag)
                        target = re.search(r"Target\s*=\s*[\"']([^\"']+)", tag)
                        office.external.append(((kind.group(1) if kind else "").rsplit("/", 1)[-1], unescape(target.group(1)) if target else ""))
            elif "/embeddings/" in low:
                office.objects.extend(ole_package(blob) or [(name.rsplit("/", 1)[-1], blob)])
            elif "/activex/" in low:
                office.traits.setdefault("activex", name)
            elif "macrosheets/" in low and low.endswith(".xml"):
                formulas = unescape("\n".join(re.findall(r"<f[^>]{0,2000}>([^<]*)</f>", blob.decode("utf-8", "replace"))))
                office.xlm.append((name, formulas))
            elif low.startswith("word/") and low.endswith(".xml"):
                xml = blob.decode("utf-8", "replace")
                instructions = _fields(xml)
                if re.search(r"(?i)\bDDE(?:AUTO)?\b", instructions):
                    office.dde.append((name, instructions[:4000]))
                if low == "word/document.xml":
                    office.text = unescape(" ".join(re.findall(r"<w:t[^>]{0,2000}>([^<]*)</w:t>", xml)))[:200000]
            elif "externallinks/" in low and b"ddeLink" in blob:
                link = re.search(rb"ddeService=\"([^\"]*)\"[^>]*ddeTopic=\"([^\"]*)\"", blob)
                office.dde.append((name, unescape(b" ".join(link.groups()).decode("utf-8", "replace")) if link else "ddeLink"))
            elif low == "xl/workbook.xml" and re.search(rb"state=\"veryHidden\"", blob):
                office.traits["very_hidden_sheet"] = name
            elif low == "xl/sharedstrings.xml":
                office.text = unescape(" ".join(re.findall(r"<t[^>]{0,2000}>([^<]*)</t>", blob.decode("utf-8", "replace"))))[:200000]
    if office.xlm or re.search(rb"(?i)vbaproject\.bin", data):
        seen = list(office.xlm)
        _macros(data, office)
        office.xlm = seen or office.xlm
    return office


def parse_ole(data: bytes) -> Office:
    import olefile

    office = Office()
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        names = ["/".join(item).lower() for item in ole.listdir()]
        office.encrypted = any(item.startswith("encryptedpackage") for item in names)
        if ole.exists("WordDocument"):
            head = ole.openstream("WordDocument").read(0x20)
            office.encrypted = office.encrypted or (len(head) > 0x0B and bool(head[0x0B] & 1))
    if not office.encrypted:
        _macros(data, office)
        office.objects.extend(ole_package(data))
    return office


def parse_rtf(data: bytes) -> Office:
    """Object data groups decoded from hex; obfuscating control words and nested groups are removed first."""
    office = Office()
    if re.search(rb"\\objupdate\b", data):
        office.traits["objupdate"] = "offset 0x{0:X}".format(data.find(b"\\objupdate"))
    budget = 2 * MAX_PART
    for match in list(re.finditer(rb"\\objdata\b", data))[:50]:
        depth, end = 1, match.end()
        limit = min(len(data), match.end() + min(MAX_PART, budget))
        while end < limit and depth:
            depth += (data[end] == 0x7B) - (data[end] == 0x7D)
            end += 1
        budget -= end - match.end()
        body = re.sub(rb"\\bin\d*|\{\\\*?[^{}]{0,200}\}|\\'[0-9A-Fa-f]{2}|\\[A-Za-z]+-?\d* ?", b"", data[match.end():end])
        digits = re.sub(rb"[^0-9A-Fa-f]", b"", body)
        blob = bytes.fromhex(digits[:len(digits) & ~1].decode("ascii"))
        where = "offset 0x{0:X}".format(match.start())
        if b"equation.3" in blob[:200].lower() or bytes.fromhex("02ce020000000000c000000000000046") in blob:
            office.traits["equation_editor"] = where
        at = blob.find(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        inner = ole_package(blob[at:]) if at >= 0 else []
        office.objects.extend(inner or [("objdata at " + where, blob)])
    template = re.search(rb"\\\*\\template\s+([^{}]{4,1000})", data)
    if template and re.search(rb"(?i)https?:|\\\\\\\\", template.group(1)):
        office.external.append(("attachedTemplate", template.group(1).decode("latin-1").strip()))
    for match in re.finditer(rb"\\fldinst[^{}]{0,20}\{?([^{}]{0,2000})", data):
        if re.search(rb"(?i)\bDDE(?:AUTO)?\b", match.group(1)):
            office.dde.append(("offset 0x{0:X}".format(match.start()), match.group(1).decode("latin-1")))
    return office
