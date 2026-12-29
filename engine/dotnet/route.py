"""The .NET route (static). Writes ``cases\\<sha256>\\dotnet\\``:

    dotnet.json         metadata / IL facts, the behaviour assessment, resources, embedded payloads
    decompiled.cs       ILSpy C# of the sample (when bin\\ildecomp is built), decompiled.json its type index
    resources\\         every manifest resource and .resources entry, as files (read-only)
    payloads\\          executables found in resources, plain or after peeling (read-only)

Images are read as pixel data when the code reads pixels (``images``); strings behind a decoder in the code are
decrypted by our own transforms (``strings``).
Keys for the peel come from the IL itself: static byte arrays (FieldRVA) and short ``ldstr`` strings.
Nothing is loaded, instantiated or executed; the decompiler reads metadata only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import stat
import time
import zlib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ida_ai_malware_analyst_plugin.analysis import dotnet_assess, dotnet_meta
from ida_ai_malware_analyst_plugin.analysis import layers as peeler
from ida_ai_malware_analyst_plugin.analysis import local_unpack
from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

from engine.dotnet import decompile, extra, il, images, lenc
from engine.dotnet import strings as string_decoder

MIN_PEEL_BYTES = 256
MAX_CANDIDATES = 24
MAX_KEYS = 48
MAX_PASSWORDS = 60
MAX_EMBEDDED = 8
MAX_PICTURES = 12
MAX_STRING_KEYS = 200   # short string constants tried as repeating-XOR keys on resources nothing else decoded
MAX_DECODED = 16
PROBE_BYTES = 4096
PICTURE_SECONDS = 25.0
LENC_SECONDS = 30.0     # all LENC containers of one sample together (PBKDF2 200k costs ~0.15 s per password)
NOISE_ENTROPY = 7.2     # RGBA with a constant alpha tops out near 6.8 for photographs
_MEDIA_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"RIFF", b"\x00\x00\x01\x00", b"ID3", b"OggS")
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass
class DotnetStep:
    summary: Dict[str, Any]
    unpack: local_unpack.LocalUnpack
    assessment: Any = None
    lines: List[str] = field(default_factory=list)


def is_dotnet(data: bytes) -> bool:
    try:
        dotnet_meta.clr_header(data)
        return True
    except Exception:
        return False


def _write_once(path: Path, blob: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file():
        path.write_bytes(blob)
        path.chmod(stat.S_IREAD)
    return path.name


def _safe(name: str, limit: int = 80) -> str:
    return (_SAFE.sub("_", name).strip("._") or "unnamed")[:limit]


def _keys_and_passwords(data: bytes, info: Dict[str, Any]) -> Tuple[List[bytes], List[bytes], List[Dict[str, Any]]]:
    fields = extra.static_field_data(data)
    keys: List[bytes] = []
    for item in fields:
        blob = item["data"]
        # key / IV sized arrays; 256-byte arrays are lookup tables (S-boxes, CRC), larger ones are payloads
        if 5 <= len(blob) <= 64 and len(set(blob)) > 2 and blob not in keys:
            keys.append(blob)
    passwords: List[bytes] = []
    # ``ldstr`` operands only: every password costs the peel a full cipher sweep per resource. The rest of the #US
    # heap and the const string fields are tried as plain XOR keys by the cheap key-reuse pass (_reuse_keys).
    for text in info.get("user_strings", ()):
        if 4 <= len(text) <= 64 and not re.search(r"\s", text) and text.isprintable():
            encoded = text.encode("utf-8")
            if encoded not in passwords:
                passwords.append(encoded)
    return keys[:MAX_KEYS], passwords[:MAX_PASSWORDS], fields


def _short_strings(data: bytes, info: Dict[str, Any]) -> List[str]:
    """Key-sized string literals (4-64 printable characters): ``ldstr`` operands first, then the rest of the #US heap
    and ``const string`` fields (an obfuscator that encrypts method bodies leaves those readable)."""
    out: Dict[str, None] = {}
    for text in list(info.get("user_strings", ())) + extra.string_constants(data):
        if 4 <= len(text) <= 64 and text.isprintable() and text.strip() == text:
            out.setdefault(text, None)
    return list(out)


def _candidates(data: bytes, case: Path, fields: Sequence[Dict[str, Any]]
                ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(resource listing for dotnet.json, blobs worth peeling, images)."""
    folder = case / "dotnet" / "resources"
    listing: List[Dict[str, Any]] = []
    peel: List[Dict[str, Any]] = []
    pictures: List[Dict[str, Any]] = []

    def consider(name: str, kind: str, blob: bytes, file_name: str) -> None:
        entry = {"name": name, "type": kind, "size": len(blob), "entropy": round(peeler.entropy(blob), 2),
                 "magic": blob[:8].hex(), "file": file_name, "sha256": hashlib.sha256(blob).hexdigest()}
        listing.append(entry)
        if len(blob) < MIN_PEEL_BYTES:
            return
        if kind.startswith("System.Drawing.") or blob.startswith(_MEDIA_MAGIC):
            entry["peeled"] = "no (image / media)"
            if len(blob) <= images.MAX_RAW:
                pictures.append({"name": name, "data": blob, "entry": entry})
            return
        peel.append({"name": name, "data": blob, "entry": entry})

    for resource in extra.manifest_resources(data):
        name, blob = str(resource["name"]), bytes(resource["data"])
        file_name = _write_once(folder / (_safe(name) + ".bin"), blob)
        entries = extra.resource_entries(blob)
        if entries is None:
            consider(name, "raw", blob, file_name)
            continue
        listing.append({"name": name, "type": ".resources", "size": len(blob), "entries": len(entries), "file": file_name})
        for item in entries:
            entry_name = "{0}/{1}".format(name, item["name"])
            entry_blob = bytes(item["data"])
            entry_file = _write_once(folder / (_safe(name, 40) + "__" + _safe(str(item["name"]), 60) + ".bin"), entry_blob)
            consider(entry_name, str(item["type"]), entry_blob, entry_file)
    for item in fields:   # large static arrays: embedded payloads compiled into the code
        blob = item["data"]
        if len(blob) >= 4096:
            name = "field {0}::{1}".format(item["owner"], item["field"])
            file_name = _write_once(folder / ("field__" + _safe(str(item["field"]), 60) + ".bin"), blob)
            consider(name, "static byte[]", blob, file_name)
    peel.sort(key=lambda item: -len(item["data"]))
    pictures.sort(key=lambda item: -len(item["data"]))
    return listing, peel[:MAX_CANDIDATES], pictures[:MAX_PICTURES]


def _executable_in(stream: bytes, keys: Sequence[bytes]) -> Optional[Tuple[str, bytes]]:
    """Cheap tests on one pixel stream: a PE as-is, compressed, or XORed with a key from the IL."""
    for prefix, body in images.strip_length(stream):
        if peeler.pe_header(body) is not None:
            return "pixels" + prefix, body
        if body[:2] in (b"\x1f\x8b", b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
            try:
                plain = zlib.decompressobj(31 if body[:2] == b"\x1f\x8b" else 15).decompress(body, peeler.MAX_LAYER_BYTES)
            except zlib.error:
                continue
            if peeler.pe_header(plain) is not None:
                return "pixels{0} -> inflate".format(prefix), plain
        for key in keys:
            if body[0] ^ key[0] == 0x4D and body[1] ^ key[1 % len(key)] == 0x5A:
                plain = _xor(body, key)
                if peeler.pe_header(plain) is not None:
                    return "pixels{0} -> xor (key from the IL)".format(prefix), plain
    return None


def _xor(blob: bytes, key: bytes) -> bytes:
    pad = (key * (len(blob) // len(key) + 1))[:len(blob)]
    return (int.from_bytes(blob, "little") ^ int.from_bytes(pad, "little")).to_bytes(len(blob), "little")


def _without_filler(how: str, blob: bytes) -> Tuple[str, bytes]:
    """Drop the pixels that only fill up the image after the PE; the note says how much (it could be an overlay)."""
    try:
        extent = peeler._pe_extent(blob)
    except Exception:
        return how, blob
    if "length prefix" in how or "inflate" in how or not 0 < extent < len(blob):
        return how, blob
    return "{0}; {1:,} trailing pixel bytes dropped".format(how, len(blob) - extent), blob[:extent]


def _picture_payload(blob: bytes, keys: Sequence[bytes], passwords: Sequence[bytes], reads_pixels: bool,
                     seconds: float) -> Tuple[Optional[Tuple[str, bytes]], str]:
    """((how, executable) or None, note). Without pixel access in the IL only near-random images are looked at,
    and only with the cheap tests; the key search needs ``GetPixel`` / ``LockBits`` in the code."""
    found, notes = images.find_images(blob)
    if not found:
        return None, "image not decoded" + (": " + notes[0] if notes else "")
    deadline = time.monotonic() + seconds
    tried = 0
    for image in found:
        level = peeler.entropy(image.rgba[:1 << 18])
        if not reads_pixels and (level < NOISE_ENTROPY or image.width * image.height < 64):
            continue
        streams = []
        for how, stream in images.pixel_streams(image):
            if time.monotonic() > deadline:
                break
            tried += 1
            hit = _executable_in(stream, keys + [item for item in passwords if item])
            if hit:
                return _without_filler("{0} {1}x{2}, {3}: {4}".format(image.kind, image.width, image.height, how, hit[0]), hit[1]), ""
            streams.append((how, stream))
        if not reads_pixels or level < 5.0:
            continue
        for how, stream in streams[:6]:
            for prefix, body in list(images.strip_length(stream))[::-1]:
                left = deadline - time.monotonic()
                if left < 1:
                    return None, "{0} pixel layouts tried (time limit), no executable".format(tried)
                result = peeler.peel(body, keys=keys, passwords=passwords, max_depth=3, time_budget=min(left, 6.0))
                for layer in result.final_payloads:
                    if peeler.pe_header(layer.data) is not None:
                        chain = local_unpack._path(result, layer.index)
                        return _without_filler("{0} {1}x{2}, {3}{4} -> {5}".format(
                            image.kind, image.width, image.height, how, prefix, chain), layer.data), ""
    return None, "{0} pixel layouts tried, no executable".format(tried) if tried else "ordinary image"


def _strip_block_padding(blob: bytes) -> bytes:
    """Drop PKCS#7 padding a block-cipher layer kept, but only past the PE's own end (never cut an overlay)."""
    pad = blob[-1] if blob else 0
    if not 1 <= pad <= 16 or blob[-pad:] != bytes([pad]) * pad:
        return blob
    try:
        extent = peeler._pe_extent(blob)
    except Exception:
        return blob
    return blob[:-pad] if 0 < extent <= len(blob) - pad else blob


def _embedded(config: Dict[str, Any], case: Path, name: str, blob: bytes, how: str, payloads: List[Dict[str, Any]],
              findings: List[StaticFinding], lines: List[str], decompile_seconds: int) -> None:
    """An executable found in a resource: save, describe, assess when .NET, decompile (bounded)."""
    from engine.signatures import yara_scan

    if len(payloads) >= MAX_EMBEDDED:
        return
    if how != "stored as-is":
        blob = _strip_block_padding(blob)
    digest = hashlib.sha256(blob).hexdigest()
    if any(item["sha256"] == digest for item in payloads):
        return
    folder = case / "dotnet" / "payloads"
    file_name = _write_once(folder / "{0}_{1}.bin".format(_safe(name, 50), digest[:12]), blob)
    record: Dict[str, Any] = {"resource": name, "via": how, "sha256": digest, "size": len(blob), "file": file_name,
                              "dotnet": is_dotnet(blob)}
    decoded = how != "stored as-is"
    if record["dotnet"]:
        assessed = dotnet_assess.assess_bytes(blob)
        if assessed is not None:
            record["assembly"] = assessed.assembly
            record["findings"] = [item.description for item in assessed.findings]
            strong = [item for item in assessed.findings if item.strong]
            weight = min(30, sum(item.weight for item in assessed.findings if item.weight > 0))
            if strong:
                findings.append(StaticFinding(
                    "unpacked_payload" if decoded else "embedded_payload",
                    "embedded .NET assembly {0!r} in resource {1} ({2}): {3}".format(
                        assessed.assembly, name, how, strong[0].description), max(weight, 15 if decoded else 10),
                    "resource " + name))
            elif weight:
                findings.append(StaticFinding("embedded_payload", "embedded .NET assembly {0!r} in resource {1}: {2}".format(
                    assessed.assembly, name, "; ".join(item.description for item in assessed.findings[:2])),
                    min(weight, 10), "resource " + name))
        if decompile_seconds:
            record["decompiled"] = decompile.run(config, folder / file_name,
                                                 folder / (Path(file_name).stem + ".cs"), decompile_seconds)
    try:
        scan = yara_scan.scan(config, folder / file_name)
        record["rule_hits"] = [hit.rule for hit in scan.hits]
    except Exception as exc:  # the scan never blocks the route
        record["rule_hits"] = []
        record["rule_note"] = str(exc)[:160]
    payloads.append(record)
    lines.append(".NET resource {0}: {1} {2} ({3:,} bytes, {4}){5}".format(
        name, ".NET assembly" if record["dotnet"] else "executable", digest[:16], len(blob), how,
        " - rules: " + ", ".join(record["rule_hits"]) if record["rule_hits"] else ""))


# --------------------------------------------------------------------------- #
# Key reuse: a key that opened one resource (or a short constant of the IL) tried on the others
# --------------------------------------------------------------------------- #


def _xor_keys_of(result: Any) -> List[Tuple[bytes, str, Any]]:
    """(key, how, layer): repeating-XOR keys the peel used straight on the resource (first layer, from offset 0)."""
    out: List[Tuple[bytes, str, Any]] = []
    for layer in result.layers:
        if layer.depth != 1 or layer.offset != 0 or not layer.ops or len(layer.ops) != 1:
            continue
        op = layer.ops[0]
        if op.get("op") != "xor" or not op.get("key_hex") or layer.kind in ("data", "shellcode"):
            continue
        try:
            key = bytes.fromhex(op["key_hex"])
        except ValueError:
            continue
        if len(key) >= 2:
            how = layer.method.replace(op["key_hex"], "").replace("()", "").strip()
            out.append((key, how[:-4] if how.endswith(" key") else how, layer))
    return out


def _text_kind(sample: bytes) -> Optional[str]:
    """'UTF-8 text, N lines' when ``sample`` reads as text: >= 95% printable after UTF-8 decoding, few decoding
    errors, and lines (or one long run of printable ASCII, e.g. Base64). Random bytes never get near this."""
    body = sample[3:] if sample.startswith(b"\xef\xbb\xbf") else sample
    if len(body) < 16:
        return None
    if peeler.is_utf16_text(body):
        return "UTF-16LE text"
    text = body.decode("utf-8", "replace")
    if text.count("\ufffd") > max(1, len(text) // 200):
        return None
    good = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    if good < 0.95 * len(text):
        return None
    lines = text.count("\n")
    if lines == 0 and not peeler.is_text(body, 0.98):
        return None
    return "{0}text".format("UTF-8 " if any(ord(c) > 0x7F for c in text) or sample.startswith(b"\xef\xbb\xbf") else "")


def _decoded_as(head: bytes) -> Optional[Tuple[str, str]]:
    """(kind, detail) when the first decrypted bytes are a recognised file, compressed data or text."""
    # cheap gate first (classify costs ~1 ms): a known magic, or a start that could be text (control bytes are rare)
    start = head[:256]
    if not (start[:2] == b"MZ" or peeler._zlib_header(start) or peeler._lzma_alone_header(start)
            or any(start.startswith(magic) for magic, _name in peeler._MAGIC)
            or sum(1 for b in start if b >= 0x20 or b in (9, 10, 13)) >= 0.9 * len(start)
            or start[1::2].count(0) >= 0.8 * len(start[1::2])):
        return None
    kind, detail = peeler.classify(head)
    if kind == "pe":
        return kind, detail
    if kind in ("archive", "executable"):
        return kind, detail
    if kind == "compressed":
        return (kind, detail) if peeler._quality(head) >= 0.9 else None
    flavour = _text_kind(head)
    return ("text", flavour) if flavour else None


def _windows(blob: bytes) -> List[bytes]:
    if len(blob) <= 3 * PROBE_BYTES:
        return [blob]
    middle = (len(blob) // 2) & ~0xF
    return [blob[:PROBE_BYTES], blob[middle:middle + PROBE_BYTES], blob[-PROBE_BYTES:]]


def _save_decoded(case: Path, name: str, plain: bytes, how: str, kind: str, detail: str, key: bytes, source: str,
                  lines: List[str]) -> Dict[str, Any]:
    """A resource decrypted to something that is not an executable (text, archive, compressed): saved read-only to
    ``dotnet\\decoded\\``, recorded with the key (hex) and where the key came from."""
    digest = hashlib.sha256(plain).hexdigest()
    file_name = _write_once(case / "dotnet" / "decoded" / "{0}_{1}.bin".format(_safe(name, 50), digest[:12]), plain)
    lines.append(".NET resource {0}: decrypted with {1} -> {2} ({3}; {4:,} bytes, sha256 {5})".format(
        name, how, kind, detail, len(plain), digest[:16]))
    return {"resource": name, "key_hex": key.hex(), "key_length": len(key), "key_source": source, "kind": kind,
            "detail": detail, "size": len(plain), "sha256": digest, "file": "decoded\\" + file_name}


def _reuse_keys(config: Dict[str, Any], case: Path, candidates: Sequence[Dict[str, Any]], decoded_names: set,
                recovered: Sequence[Tuple[bytes, str, str]], keys: Sequence[bytes], strings: Sequence[str],
                payloads: List[Dict[str, Any]], findings: List[StaticFinding], lines: List[str],
                indicators: List[Tuple[str, str, int]], decompile_seconds: int, deadline: float
                ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Try every known key on each resource still undecoded: keys recovered from a sibling resource first, then
    static byte arrays and short string constants of the IL. Accepted only when the result is an executable, an
    archive / compressed stream that really inflates, or text, over the whole blob (three windows)."""
    trials: List[Tuple[bytes, str]] = []
    seen = set()
    for key, how, resource in recovered:
        if key not in seen:
            seen.add(key)
            trials.append((key, "key recovered from resource {0} ({1})".format(resource, how)))
    for key in keys:
        if key not in seen:
            seen.add(key)
            trials.append((key, "static byte[] in the IL"))
    for text in strings[:MAX_STRING_KEYS]:
        key = text.encode("utf-8")
        if key not in seen and len(set(key)) > 1:
            seen.add(key)
            trials.append((key, "string constant in the IL"))
    decoded: List[Dict[str, Any]] = []
    used: List[Dict[str, Any]] = []
    for candidate in candidates:
        name, blob = candidate["name"], candidate["data"]
        if name in decoded_names or peeler.classify(blob[:PROBE_BYTES])[0] != "data" or len(decoded) >= MAX_DECODED:
            continue
        head = blob[:PROBE_BYTES]
        for key, source in trials:
            if time.monotonic() > deadline:
                return decoded, used
            found = _decoded_as(_xor(head, key))
            if found is None:
                continue
            plain = _xor(blob, key)
            kind, detail = found
            if kind == "pe":
                if peeler.pe_header(plain) is None:
                    continue
            elif kind == "text":
                if not all(_text_kind(part) for part in _windows(plain)[1:]):
                    continue
                detail = "{0}, {1:,} lines".format(detail, plain.count(b"\n") + (0 if plain.endswith(b"\n") else 1))
            how = "XOR key {0} ({1})".format(key.hex(), source)
            if kind == "pe":
                record: Dict[str, Any] = {"resource": name, "key_hex": key.hex(), "key_length": len(key), "key_source": source,
                                          "kind": kind, "detail": detail, "size": len(plain),
                                          "sha256": hashlib.sha256(plain).hexdigest(), "file": "see payloads"}
                _embedded(config, case, name, plain, how, payloads, findings, lines, decompile_seconds)
            else:
                record = _save_decoded(case, name, plain, how, kind, detail, key, source, lines)
                for ikind, value in peeler.layer_indicators(plain, "text" if kind == "text" else kind):
                    indicators.append((ikind, value, 0))
                if kind in ("archive", "compressed", "executable"):
                    left = deadline - time.monotonic()
                    if left > 1:
                        inner = peeler.peel(plain, max_depth=3, time_budget=min(left, 8.0))
                        for layer in inner.final_payloads:
                            if peeler.pe_header(layer.data) is not None:
                                _embedded(config, case, name, layer.data, how + " -> " + local_unpack._path(inner, layer.index),
                                          payloads, findings, lines, decompile_seconds)
            candidate["entry"]["peeled"] = "{0}; decrypted with {1} -> {2}".format(
                candidate["entry"].get("peeled", ""), how, detail).lstrip("; ")
            candidate["entry"]["decoded"] = record
            decoded.append(record)
            used.append({"resource": name, "key_hex": key.hex(), "source": source, "result": "{0} ({1})".format(kind, detail)})
            decoded_names.add(name)
            break
    return decoded, used


_BASE64 = re.compile(r"^[A-Za-z0-9+/]{4,}={0,2}$")


def _parent_names(info: Dict[str, Any], decoded_strings: Sequence[Any]) -> Dict[str, str]:
    """Type / member names the parent spells out: ``ldstr`` operands, short Base64 literals decoded, and strings our
    decoders recovered. {name: how it appears}."""
    out: Dict[str, str] = {}
    for text in info.get("user_strings", ()):
        if 3 <= len(text) <= 200:
            out.setdefault(text, "ldstr")
            if len(text) % 4 == 0 and _BASE64.match(text):
                try:
                    plain = base64.b64decode(text, validate=True).decode("ascii")
                except (ValueError, UnicodeDecodeError):
                    continue
                if plain.isprintable() and 3 <= len(plain) <= 200:
                    out.setdefault(plain, "Base64 literal")
    for item in decoded_strings:
        value = str(getattr(item, "value", "") or "")
        if 3 <= len(value) <= 200:
            out.setdefault(value, "decoded string")
    return out


def _link_reflection(case: Path, info: Dict[str, Any], decoded_strings: Sequence[Any], payloads: List[Dict[str, Any]],
                     findings: List[StaticFinding], lines: List[str], trusted: bool) -> None:
    """A parent that names a type of an embedded .NET assembly it carries (often Base64) and resolves members by
    reflection calls into that assembly: link the two. When the parent also decrypted other payloads, the embedded
    assembly is the crypter's helper library (its decrypter), not the payload, whatever its own verdict says."""
    called = {str(name).lower() for name, _count in info.get("calls", ())}
    reflective = any(name.endswith(("type::getmethod", "assembly::gettype", "module::gettype")) for name in called) and any(
        name.endswith(("methodbase::invoke", "methodinfo::invoke", "type::invokemember")) for name in called)
    if not reflective:
        return
    names = None
    for record in payloads:
        if not record.get("dotnet"):
            continue
        try:
            child = dotnet_meta.analyse((case / "dotnet" / "payloads" / record["file"]).read_bytes())
        except Exception:
            continue
        if names is None:
            names = _parent_names(info, decoded_strings)
        types = {str(name) for name in child.get("types", ()) if "." in str(name) and len(str(name)) >= 4}
        hits = [(name, names[name]) for name in types if name in names]
        if not hits:
            continue
        others = [item for item in payloads if item is not record and item.get("via") != "stored as-is"]
        role = ("helper library the parent calls by reflection (decrypter of the other payloads), not the payload"
                if others else "library the parent calls into by reflection")
        record["role"] = role
        # children.py reads cipher words out of "via" ("not", "add", "key", ...): keep the appended text free of them
        record["via"] = "{0}; {1}".format(record.get("via", ""), "helper library (unpacks the other payloads), the payload is "
                                          "elsewhere" if others else "library called by the parent through reflection")
        shown = ", ".join("{0} ({1})".format(name, how) for name, how in sorted(hits)[:3])
        findings.append(StaticFinding("embedded_payload", "parent invokes embedded assembly {0!r} by reflection: names its "
                                      "type(s) {1}".format(record.get("assembly", ""), shown), 0 if trusted else 10,
                                      "resource " + str(record.get("resource", ""))))
        lines.append(".NET resource {0}: {1} - {2}".format(record.get("resource"), role, shown))


def run(config: Dict[str, Any], sample: Path, case: Path, pe: Any, known_families: set) -> DotnetStep:
    from engine.signatures import yara_scan

    settings = config.get("dotnet", {}) if isinstance(config.get("dotnet", {}), dict) else {}
    started = time.monotonic()
    data = sample.read_bytes()
    out_dir = case / "dotnet"
    out_dir.mkdir(exist_ok=True)
    try:
        info = dotnet_meta.analyse(data)
    except Exception as exc:
        note = ".NET metadata could not be read: {0}".format(str(exc)[:200])
        (out_dir / "dotnet.json").write_text(json.dumps({"error": note}, indent=2), encoding="utf-8")
        return DotnetStep({"error": note}, local_unpack.LocalUnpack(note=note), None, [note])
    assessed = dotnet_assess.assess_info(info)
    keys, passwords, fields = _keys_and_passwords(data, info)
    listing, candidates, pictures = _candidates(data, case, fields)
    try:
        module: Optional[il.Module] = il.Module(data)
    except Exception:   # the assessment above already read what it could
        module = None

    trusted = bool(getattr(pe, "signature_verified", False))
    budget = float(settings.get("peel_seconds", 60))
    decompile_seconds = int(settings.get("decompile_seconds", 240)) if settings.get("decompile", True) else 0
    findings: List[StaticFinding] = []
    rule_hits: List[Any] = []
    lines: List[str] = []
    payloads: List[Dict[str, Any]] = []
    indicators: List[Tuple[str, str, int]] = []
    peel_log: List[Dict[str, Any]] = []
    decoded_names: set = set()       # resources opened (or stored plain): the key-reuse pass leaves them alone
    recovered: List[Tuple[bytes, str, str]] = []   # (repeating-XOR key, how, resource) that opened a resource
    resource_keys: List[Dict[str, Any]] = []
    decoded_resources: List[Dict[str, Any]] = []
    lenc_passwords: Optional[List[bytes]] = None
    lenc_deadline: Optional[float] = None
    for candidate in candidates:
        name, blob = candidate["name"], candidate["data"]
        if peeler.pe_header(blob) is not None:
            decoded_names.add(name)
            candidate["entry"]["peeled"] = "executable stored as-is"
            _embedded(config, case, name, blob, "stored as-is", payloads, findings, lines, decompile_seconds)
            continue
        if lenc.is_container(blob):
            if lenc_passwords is None:
                lenc_passwords = lenc.candidates(_short_strings(data, info))
            if lenc_deadline is None:
                lenc_deadline = time.monotonic() + float(settings.get("lenc_seconds", LENC_SECONDS))
            opened = lenc.open_container(blob, lenc_passwords, lenc_deadline)
            if opened is not None:
                plain, inner_name, password = opened
                lenc_passwords.remove(password)
                lenc_passwords.insert(0, password)   # one builder key opens every container of the sample
                decoded_names.add(name)
                how = ("LENC container {0!r} decrypted (PBKDF2-SHA256 key from an IL string constant, Poly1305 tag "
                       "verified; Rabbit -> RC2-CBC -> AES-256-CBC)").format(inner_name[:40])
                candidate["entry"]["peeled"] = how
                lines.append(".NET resource {0}: {1}, {2:,} bytes".format(name, how, len(plain)))
                if peeler.pe_header(plain) is not None:
                    _embedded(config, case, name, plain, how, payloads, findings, lines, decompile_seconds)
                    continue
                blob = plain   # not an executable itself: peel the plaintext instead
            else:
                candidate["entry"]["peeled"] = "LENC container: no IL string constant verified its Poly1305 tag"
        remaining = budget - (time.monotonic() - started)
        if remaining <= 1:
            candidate["entry"]["peeled"] = "skipped (time budget)"
            continue
        result = peeler.peel(blob, keys=keys, passwords=passwords, time_budget=min(remaining, 20.0))
        summary = local_unpack.summarize(result, trusted)
        candidate["entry"]["peeled"] = "{0} layer(s)".format(len(result.layers))
        peel_log.append({"resource": name, "layers": len(result.layers), "notes": list(getattr(result, "notes", ()) or ())[:4]})
        by_index = {layer.index: layer for layer in result.layers}
        if any(layer.depth == 1 and layer.offset == 0 and layer.size * 10 >= len(blob) * 9
               and layer.kind in ("pe", "archive", "compressed", "executable", "text", "utf16_text") for layer in result.layers):
            decoded_names.add(name)
        for key, how, layer in _xor_keys_of(result):
            recovered.append((key, how, name))
            resource_keys.append({"resource": name, "key_hex": key.hex(), "source": how,
                                  "result": "{0} ({1})".format(layer.kind, layer.detail)})
            if layer.kind != "pe" and layer.size * 10 >= len(blob) * 9 and len(decoded_resources) < MAX_DECODED:
                decoded_resources.append(_save_decoded(case, name, layer.data, "XOR key {0} ({1})".format(key.hex(), how),
                                                       layer.kind, layer.detail, key, how, lines))
        for index, kind, _sha, how in summary.payloads:
            layer = by_index.get(index)
            if layer is not None and peeler.pe_header(layer.data) is not None:
                _embedded(config, case, name, layer.data, how or kind, payloads, findings, lines, decompile_seconds)
        for item in summary.findings:
            if item.category == "unpacked_payload":
                continue   # reported per payload above, with the .NET assessment of what was found
            findings.append(replace(item, description="resource {0}: {1}".format(name, item.description)))
        for kind, value, layer_index in summary.indicators:
            indicators.append((kind, value, layer_index))
        hits, hit_lines = yara_scan.scan_layers(config, result, known_families)
        rule_hits.extend(hits)
        lines.extend("resource {0}: {1}".format(name, line) for line in list(hit_lines) + list(summary.lines))
    called = {str(name) for name, _count in info.get("calls", ())}
    reads_pixels = il.pixel_access(sorted(called))
    picture_end = time.monotonic() + PICTURE_SECONDS
    for picture in pictures:
        left = picture_end - time.monotonic()
        if left < 1:
            picture["entry"]["peeled"] = "no (image, time budget)"
            continue
        hit, note = _picture_payload(picture["data"], keys, passwords, reads_pixels, left)
        picture["entry"]["peeled"] = "image: " + (hit[0] if hit else note)
        if hit:
            _embedded(config, case, picture["name"], hit[1], hit[0], payloads, findings, lines, decompile_seconds)

    # key reuse: keys that opened a sibling resource, then static arrays and short string constants of the IL
    reuse_deadline = time.monotonic() + float(settings.get("key_reuse_seconds", 10))
    reused_decoded, reused = _reuse_keys(config, case, candidates, decoded_names, recovered, keys,
                                            _short_strings(data, info), payloads, findings, lines, indicators,
                                            decompile_seconds, reuse_deadline)
    resource_keys.extend(reused)
    decoded_resources.extend(reused_decoded)
    if resource_keys:
        lines.append("resource keys: " + "; ".join("{0} <- XOR {1} ({2})".format(item["resource"], item["key_hex"], item["source"])
                                                   for item in resource_keys[:8]))

    # strings protected by a decoder in the code (our own transforms with keys from the IL)
    decoded = (string_decoder.decode_strings(data, module, float(settings.get("string_seconds", string_decoder.TIME_BUDGET)))
               if module is not None else {"strings": [], "blobs": [], "unresolved": [], "note": "IL not readable"})
    for method_name, offset, blob in decoded["blobs"]:
        if peeler.pe_header(blob) is not None:
            _embedded(config, case, "Base64 literal in {0}".format(method_name), blob, "Base64 string at 0x{0:X}".format(offset),
                      payloads, findings, lines, decompile_seconds)
    visible = set(info.get("user_strings", ()))
    hidden: List[str] = []
    for item in decoded["strings"]:
        for kind, value in peeler.layer_indicators(item.value.encode("latin-1", "replace"), "text"):
            if value not in hidden and not any(value in text for text in visible):
                hidden.append(value)
                indicators.append((kind, value, 0))
    if hidden:
        findings.append(StaticFinding("hidden_ioc", "{0} network indicator(s) visible only after decoding .NET strings: {1}".format(
            len(hidden), ", ".join(hidden[:6])), 0 if trusted else 8, "decoded .NET strings"))
    if decoded["strings"]:
        lines.append("{0} protected .NET string(s) decoded ({1})".format(
            len(decoded["strings"]), "; ".join(sorted({item.algorithm for item in decoded["strings"]})[:3])))
    for item in decoded["unresolved"][:3]:
        lines.append(".NET string decoder not resolved: {0} ({1} calls)".format(item["decoder"], item["calls"]))

    _link_reflection(case, info, decoded["strings"], payloads, findings, lines, trusted)

    if any(item["via"] != "stored as-is" for item in payloads) and not any(f.category == "unpacked_payload" for f in findings):
        # a decoded executable without strong behaviour of its own still says the resource hid code
        first = next(item for item in payloads if item["via"] != "stored as-is")
        findings.append(StaticFinding("unpacked_payload", "executable decoded out of resource {0} ({1}) with keys from the "
                                      "IL".format(first["resource"], first["via"]), 0 if trusted else 15,
                                      "resource " + first["resource"]))

    # de4dot (static: emulated string decryption, never the sample's own code) on an obfuscated assembly; the cleaned
    # copy feeds the decompiler, and strings that only it shows count as hidden
    cleaned: Dict[str, Any] = {"status": "disabled (dotnet.de4dot = false)"}
    to_decompile = sample
    if settings.get("de4dot", True):     # every assembly: de4dot also names obfuscators the assessment misses
        from engine.dotnet import deobfuscate

        cleaned = deobfuscate.run(config, sample, out_dir, int(settings.get("de4dot_seconds", 120)), assessed.obfuscation)
        if cleaned.get("file"):
            to_decompile = Path(cleaned["file"])
            try:
                after = dotnet_meta.analyse(to_decompile.read_bytes())
            except Exception as exc:
                after = {}
                cleaned["note"] = "cleaned copy not readable: {0}".format(str(exc)[:120])
            new_strings = [text for text in after.get("user_strings", ()) if text not in visible]
            cleaned["new_strings"] = len(new_strings)
            cleaned["strings"] = new_strings[:2000]
            found_now: List[str] = []
            for text in new_strings:
                for kind, value in peeler.layer_indicators(text.encode("utf-8", "replace"), "text"):
                    if value not in hidden and value not in found_now:
                        found_now.append(value)
                        indicators.append((kind, value, 0))
            if cleaned.get("detected") and "unknown" not in str(cleaned["detected"]).lower() and not assessed.obfuscation:
                lines.append("de4dot named an obfuscator the assessment did not: " + str(cleaned["detected"]))
            if found_now:
                findings.append(StaticFinding("hidden_ioc", "{0} indicator(s) visible only after de4dot: {1}".format(
                    len(found_now), ", ".join(found_now[:6])), 0 if trusted else 8, "de4dot " + (cleaned.get("detected") or "")))
            lines.append("de4dot ({0}): {1}; {2} new string(s) after cleaning, {3} indicator(s)".format(
                cleaned.get("detected") or "no obfuscator named", cleaned["status"], len(new_strings), len(found_now)))
        else:
            lines.append("de4dot: {0} {1}".format(cleaned.get("status"), cleaned.get("note", ""))[:200])

    decompiled: Dict[str, Any] = {"status": "disabled"}
    if decompile_seconds:
        decompiled = decompile.run(config, to_decompile, out_dir / "decompiled.cs", decompile_seconds)
        if to_decompile != sample:
            decompiled["source"] = "de4dot cleaned copy"

    facts = {k: v for k, v in info.items() if k != "per_method"}
    facts["per_method"] = [item for item in info.get("per_method", ()) if item.get("strings") or item.get("calls")][:3000]
    summary_out: Dict[str, Any] = {
        "assembly": assessed.assembly, "entry_point": assessed.entry_point, "runtime": info.get("runtime", ""),
        "code_visible": assessed.code_visible, "hidden_reason": assessed.hidden_reason,
        "methods": assessed.methods, "methods_with_il": assessed.methods_with_body, "call_sites": assessed.calls,
        "obfuscation": list(assessed.obfuscation),
        "findings": [{"category": f.category, "weight": f.weight, "behaviour": f.behaviour, "strong": f.strong,
                      "description": f.description, "method": f.location} for f in assessed.findings],
        "notes": list(assessed.notes),
        "keys_from_il": len(keys), "passwords_from_il": len(passwords),
        "static_arrays": [{"owner": f["owner"], "field": f["field"], "size": f["size"]} for f in fields][:200],
        "resources": listing, "peel": peel_log, "payloads": payloads,
        "resource_keys": resource_keys, "decoded_resources": decoded_resources,
        "pixel_access": reads_pixels,
        "decoded_strings": [item.to_dict() for item in decoded["strings"]],
        "unresolved_decoders": decoded["unresolved"], "string_note": decoded["note"],
        "hidden_indicators": [{"kind": k, "value": v, "layer": i} for k, v, i in indicators],
        "de4dot": cleaned, "decompiled": decompiled, "seconds": round(time.monotonic() - started, 2),
    }
    (out_dir / "dotnet.json").write_text(json.dumps(dict(summary_out, metadata=facts), indent=1, ensure_ascii=False,
                                                    default=str), encoding="utf-8")
    unpack = local_unpack.LocalUnpack(
        findings=tuple(findings), rule_hits=tuple(rule_hits), lines=tuple(lines[:local_unpack.MAX_LINES]),
        payloads=tuple((0, "dotnet-resource", item["sha256"], "{0} ({1})".format(item["resource"], item["via"]))
                       for item in payloads),
        indicators=tuple(indicators), note="")
    return DotnetStep(summary_out, unpack, assessed, assessed.summary_lines() + lines)


def merge(first: local_unpack.LocalUnpack, second: local_unpack.LocalUnpack) -> local_unpack.LocalUnpack:
    """The L1b peel of the file plus the .NET route's resource peel, for the L3 verdict."""
    return replace(first,
                   findings=tuple(first.findings) + tuple(second.findings),
                   rule_hits=tuple(first.rule_hits) + tuple(second.rule_hits),
                   lines=tuple((list(first.lines) + list(second.lines))[:local_unpack.MAX_LINES]),
                   payloads=tuple(first.payloads) + tuple(second.payloads),
                   indicators=tuple(first.indicators) + tuple(second.indicators))
