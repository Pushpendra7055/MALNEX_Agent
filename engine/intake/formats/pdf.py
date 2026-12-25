"""PDF objects and streams, read by scanning for objects (works on files with a damaged cross-reference table)."""

from __future__ import annotations

import base64
import binascii
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from engine.intake.formats.scripts import inflate

MAX_OBJECTS = 20000
MAX_STREAM = 16 * 1024 * 1024
MAX_TOTAL = 96 * 1024 * 1024
TIME_BUDGET = 20.0
_KEYS = ("JavaScript", "JS", "Launch", "OpenAction", "AA", "EmbeddedFile", "URI", "SubmitForm", "GoToR", "RichMedia", "XFA",
         "AcroForm", "Encrypt", "ObjStm")


@dataclass
class Document:
    keys: Dict[str, int] = field(default_factory=dict)
    objects: int = 0
    javascript: List[Tuple[str, str]] = field(default_factory=list)      # (location, code)
    launches: List[Tuple[str, str]] = field(default_factory=list)        # (location, dictionary text)
    uris: List[str] = field(default_factory=list)
    files: List[Tuple[str, bytes]] = field(default_factory=list)         # (name, data)
    text_streams: List[Tuple[str, bytes]] = field(default_factory=list)
    encrypted: bool = False
    auto_open: bool = False
    notes: List[str] = field(default_factory=list)


def _names(text: bytes) -> bytes:
    """``/J#61vaScript`` -> ``/JavaScript``."""
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), text)


def pdf_string(raw: bytes) -> str:
    """A ``(literal)`` or ``<hex>`` string as text."""
    if raw.startswith(b"<"):
        digits = re.sub(rb"[^0-9A-Fa-f]", b"", raw)
        value = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
    else:
        table = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"", b"f": b"", b"\n": b"", b"\r": b""}
        value = re.sub(rb"\\([0-7]{1,3}|.)", lambda m: bytes([int(m.group(1), 8) & 0xFF]) if m.group(1)[:1].isdigit()
                       and m.group(1)[:1] < b"8" else table.get(m.group(1), m.group(1)), raw[1:-1], flags=re.S)
    if value[:2] == b"\xfe\xff":
        return value[2:].decode("utf-16-be", "replace")
    return value.decode("latin-1")


def _string_at(body: bytes, position: int) -> bytes:
    """The string token starting at the first non-space byte (balanced parentheses, bounded)."""
    while position < len(body) and body[position:position + 1].isspace():
        position += 1
    if body[position:position + 1] == b"<" and body[position:position + 2] != b"<<":
        end = body.find(b">", position)
        return body[position:end + 1] if end > 0 else b""
    if body[position:position + 1] != b"(":
        return b""
    depth, index = 0, position
    while index < min(len(body), position + (1 << 20)):
        char = body[index]
        if char == 0x5C:
            index += 2
            continue
        depth += (char == 0x28) - (char == 0x29)
        index += 1
        if depth == 0:
            return body[position:index]
    return b""


def _decode_stream(dictionary: bytes, raw: bytes) -> Tuple[bytes, bool]:
    filters = re.search(rb"/Filter\s*(\[[^\]]*\]|/\w+)", dictionary)
    data, complete = raw, True
    for name in re.findall(rb"/(\w+)", filters.group(1))[:8] if filters else []:
        if name in (b"FlateDecode", b"Fl"):
            data = inflate(data.lstrip(b"\r\n"), MAX_STREAM)
        elif name in (b"ASCIIHexDecode", b"AHx"):
            digits = re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">")[0])
            data = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
        elif name in (b"ASCII85Decode", b"A85"):
            try:
                data = base64.a85decode(re.sub(rb"\s", b"", data.split(b"~>")[0]))
            except (ValueError, binascii.Error):
                return b"", False
        else:
            complete = False      # image codecs, LZW, RunLength: not needed for script content
            break
    return data, complete


def parse(data: bytes) -> Document:
    doc = Document()
    bodies: List[Tuple[str, bytes, bytes]] = []            # (id, dictionary, decoded stream)
    raw_by_id: Dict[str, bytes] = {}
    total = scanned = 0
    deadline = time.monotonic() + TIME_BUDGET
    for match in re.finditer(rb"(\d{1,10})\s+(\d{1,5})\s+obj\b", data):
        if len(bodies) >= MAX_OBJECTS:
            doc.notes.append("object limit reached")
            break
        start = match.end()
        end = data.find(b"endobj", start)
        body = data[start:end if end >= 0 else len(data)]
        scanned += len(body)
        if scanned > 4 * len(data) + (1 << 20) or time.monotonic() > deadline:      # objects without an end overlap
            doc.notes.append("object scan stopped at its limit (overlapping or endless objects)")
            break
        marker = re.search(rb"stream\r?\n", body)
        stream = b""
        dictionary = _names(body[:marker.start()] if marker else body)
        if marker and total < MAX_TOTAL and b"/Image" not in dictionary:
            length = re.search(rb"/Length\s+(\d{1,10})(?!\s+\d+\s+R)", dictionary)
            raw = data[start + marker.end():start + marker.end() + int(length.group(1))] if length else b""
            if not raw or b"endstream" not in data[start + marker.end() + len(raw):start + marker.end() + len(raw) + 16]:
                stop = data.find(b"endstream", start + marker.end())
                raw = data[start + marker.end():stop if stop >= 0 else len(data)]
            stream, _complete = _decode_stream(dictionary, raw[:MAX_STREAM])
            total += len(stream)
        identifier = match.group(1).decode()
        bodies.append((identifier, dictionary, stream))
        raw_by_id[identifier] = stream
        if b"/ObjStm" in dictionary and stream:
            first = re.search(rb"/First\s+(\d{1,9})", dictionary)
            count = re.search(rb"/N\s+(\d{1,7})", dictionary)
            if first and count:
                head = stream[:int(first.group(1))].split()
                offsets = [(head[i].decode("latin-1"), int(head[i + 1])) for i in range(0, min(len(head) - 1, 2 * int(count.group(1))), 2)
                           if head[i + 1].isdigit()]
                for index, (inner, offset) in enumerate(offsets[:MAX_OBJECTS]):
                    begin = int(first.group(1)) + offset
                    finish = int(first.group(1)) + offsets[index + 1][1] if index + 1 < len(offsets) else len(stream)
                    bodies.append((inner, _names(stream[begin:finish]), b""))
    doc.objects = len(bodies)
    trailer = b" ".join(re.findall(rb"trailer(.{0,2000}?)startxref", data, re.S))
    for text in [item[1] for item in bodies] + [_names(trailer)]:
        for key in _KEYS:
            if b"/" + key.encode() in text and re.search(rb"/" + key.encode() + rb"(?![A-Za-z0-9])", text):
                doc.keys[key] = doc.keys.get(key, 0) + 1
    doc.encrypted = "Encrypt" in doc.keys
    doc.auto_open = "OpenAction" in doc.keys or "AA" in doc.keys
    for identifier, dictionary, stream in bodies:
        where = "object {0}".format(identifier)
        if time.monotonic() > deadline:
            doc.notes.append("time limit: not every object was examined")
            break
        for match in re.finditer(rb"/JS(?![A-Za-z0-9])\s*", dictionary):
            if time.monotonic() > deadline:
                break
            token = _string_at(dictionary, match.end())
            code = pdf_string(token) if token else ""
            reference = re.match(rb"(\d{1,10})\s+\d+\s+R", dictionary[match.end():])
            if reference:
                code = raw_by_id.get(reference.group(1).decode(), b"").decode("latin-1")
            if code.strip():
                doc.javascript.append((where, code))
        if re.search(rb"/S\s*/Launch", dictionary):
            strings = [pdf_string(_string_at(dictionary, m.end())) for m in re.finditer(rb"/(?:F|UF|P|D)(?![A-Za-z0-9])\s*(?=[(<])", dictionary)]
            doc.launches.append((where, " ".join(item for item in strings if item)[:2000]))
        for match in re.finditer(rb"/URI(?![A-Za-z0-9])\s*(?=\()", dictionary):
            value = pdf_string(_string_at(dictionary, match.end()))
            if value and value not in doc.uris and len(doc.uris) < 500:
                doc.uris.append(value)
        if b"/Filespec" in dictionary or b"/EF" in dictionary:
            reference = re.search(rb"/EF\s*<<.{0,200}?/(?:F|UF)\s+(\d{1,10})\s+\d+\s+R", dictionary, re.S)
            name = re.search(rb"/(?:UF|F)\s*(?=[(<](?!<))", dictionary)
            if reference and raw_by_id.get(reference.group(1).decode()):
                label = pdf_string(_string_at(dictionary, name.end())) if name else "embedded"
                doc.files.append((label, raw_by_id[reference.group(1).decode()]))
        if stream and len(doc.text_streams) < 200 and (b"/XFA" in dictionary or b"<script" in stream[:200000]):
            doc.text_streams.append((where, stream))
    if not bodies:
        doc.notes.append("no readable PDF object")
    return doc
