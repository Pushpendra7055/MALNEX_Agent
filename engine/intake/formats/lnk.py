"""Windows shortcut reader (MS-SHLLINK), written from the specification. The target is never resolved or opened."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

_STRINGS = ((0x4, "description"), (0x8, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"), (0x40, "icon"))
_SHOW = {1: "normal", 3: "maximized", 7: "minimized"}


@dataclass
class Shortcut:
    fields: Dict[str, str] = field(default_factory=dict)
    show: str = "normal"
    icon_index: int = 0
    target_size: int = 0
    overlay: bytes = b""          # data after the terminal block (payloads are often appended here)
    notes: List[str] = field(default_factory=list)

    @property
    def target(self) -> str:
        for key in ("environment_target", "local_path", "network_path", "id_list_path", "relative_path"):
            if self.fields.get(key):
                return self.fields[key]
        return ""

    @property
    def command(self) -> str:
        return (self.target + " " + self.fields.get("arguments", "")).strip()


def _zero(data: bytes, start: int, wide: bool = False) -> str:
    if start <= 0 or start >= len(data):
        return ""
    if wide:
        end = start
        while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
            end += 2
        return data[start:end].decode("utf-16-le", "replace")
    end = data.find(b"\0", start)
    return data[start:end if end >= 0 else len(data)].decode("latin-1")


def _id_list(blob: bytes) -> str:
    """Path text from the shell item ids (drive, folder and file items)."""
    parts, position = [], 0
    while position + 2 <= len(blob) and len(parts) < 64:
        size = struct.unpack_from("<H", blob, position)[0]
        if size < 3:
            break
        item = blob[position + 2:position + size]
        position += size
        kind = item[0] & 0x70
        if kind == 0x20 and len(item) > 1:
            parts.append(_zero(item + b"\0", 1).rstrip("\\"))
        elif kind == 0x30 and len(item) > 12:
            name = _zero(item + b"\0\0", 12, bool(item[0] & 4))
            at = item.rfind(b"\xef\xbe")     # extension block 0xBEEF0004 holds the long Unicode name
            if at >= 4 and item[at - 2:at] == b"\x04\x00":
                version = struct.unpack_from("<H", item, at - 4)[0]
                start = at + 2 + {3: 12, 7: 30, 8: 34, 9: 38}.get(version, 38)
                long_name = _zero(item + b"\0\0", start, True)
                if long_name and long_name.isprintable():
                    name = long_name
            parts.append(name)
    return "\\".join(item for item in parts if item)


def _link_info(data: bytes) -> Tuple[str, str]:
    if len(data) < 28:
        return "", ""
    header, flags, _volume, local, network, suffix = struct.unpack_from("<6I", data, 4)
    wide_local = struct.unpack_from("<I", data, 28)[0] if header >= 0x24 and len(data) >= 36 else 0
    wide_suffix = struct.unpack_from("<I", data, 32)[0] if header >= 0x24 and len(data) >= 36 else 0
    tail = _zero(data, wide_suffix, True) if wide_suffix else _zero(data, suffix)
    local_path = network_path = ""
    if flags & 1:
        local_path = (_zero(data, wide_local, True) if wide_local else _zero(data, local)) + tail
    if flags & 2 and network and network + 12 <= len(data):
        name = struct.unpack_from("<I", data, network + 8)[0]
        network_path = (_zero(data, network + name) + "\\" + tail).rstrip("\\")
    return local_path, network_path


def parse(data: bytes) -> Shortcut:
    """Raises ``ValueError`` for data that is not a shortcut; damaged tails are reported in ``notes``."""
    if len(data) < 0x4C or data[:4] != b"\x4c\0\0\0":
        raise ValueError("not a shell link")
    link = Shortcut()
    flags = struct.unpack_from("<I", data, 0x14)[0]
    link.target_size, link.icon_index, show = struct.unpack_from("<IiI", data, 0x34)
    link.show = _SHOW.get(show, "normal")
    position = 0x4C
    try:
        if flags & 1:
            size = struct.unpack_from("<H", data, position)[0]
            link.fields["id_list_path"] = _id_list(data[position + 2:position + 2 + size])
            position += 2 + size
        if flags & 2:
            size = struct.unpack_from("<I", data, position)[0]
            local, network = _link_info(data[position:position + size])
            link.fields["local_path"], link.fields["network_path"] = local, network
            position += max(4, size)
        wide = bool(flags & 0x80)
        for bit, name in _STRINGS:
            if not flags & bit:
                continue
            count = struct.unpack_from("<H", data, position)[0] * (2 if wide else 1)
            raw = data[position + 2:position + 2 + count]
            if len(raw) < count:
                raise struct.error("string past the end")
            link.fields[name] = raw.decode("utf-16-le" if wide else "latin-1", "replace")
            position += 2 + count
        for _ in range(64):
            if position + 4 > len(data):
                break
            size = struct.unpack_from("<I", data, position)[0]
            if size < 4:
                position += 4
                break
            block = data[position:position + size]
            signature = struct.unpack_from("<I", block, 4)[0] if len(block) >= 8 else 0
            if signature == 0xA0000001 and len(block) >= 0x314:
                link.fields["environment_target"] = _zero(block, 0x10C, True) or _zero(block, 8)
            elif signature == 0xA0000003 and len(block) >= 0x60:
                link.fields["machine_id"] = _zero(block, 16)
            position += size
    except struct.error as exc:
        link.notes.append("damaged shortcut: {0}".format(exc))
    link.overlay = data[position:]
    link.fields = {key: value for key, value in link.fields.items() if value}
    return link
