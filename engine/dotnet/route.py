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

from engine.dotnet import decompile, extra, il, images
from engine.dotnet import strings as string_decoder

MIN_PEEL_BYTES = 256
MAX_CANDIDATES = 24
MAX_KEYS = 48
MAX_PASSWORDS = 60
MAX_EMBEDDED = 8
MAX_PICTURES = 12
PICTURE_SECONDS = 25.0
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
    for text in info.get("user_strings", ()):
        if 4 <= len(text) <= 64 and not re.search(r"\s", text) and text.isprintable():
            encoded = text.encode("utf-8")
            if encoded not in passwords:
                passwords.append(encoded)
    return keys[:MAX_KEYS], passwords[:MAX_PASSWORDS], fields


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
    for candidate in candidates:
        name, blob = candidate["name"], candidate["data"]
        if peeler.pe_header(blob) is not None:
            candidate["entry"]["peeled"] = "executable stored as-is"
            _embedded(config, case, name, blob, "stored as-is", payloads, findings, lines, decompile_seconds)
            continue
        remaining = budget - (time.monotonic() - started)
        if remaining <= 1:
            candidate["entry"]["peeled"] = "skipped (time budget)"
            continue
        result = peeler.peel(blob, keys=keys, passwords=passwords, time_budget=min(remaining, 20.0))
        summary = local_unpack.summarize(result, trusted)
        candidate["entry"]["peeled"] = "{0} layer(s)".format(len(result.layers))
        peel_log.append({"resource": name, "layers": len(result.layers), "notes": list(getattr(result, "notes", ()) or ())[:4]})
        by_index = {layer.index: layer for layer in result.layers}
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

    if any(item["via"] != "stored as-is" for item in payloads) and not any(f.category == "unpacked_payload" for f in findings):
        # a decoded executable without strong behaviour of its own still says the resource hid code
        first = next(item for item in payloads if item["via"] != "stored as-is")
        findings.append(StaticFinding("unpacked_payload", "executable decoded out of resource {0} ({1}) with keys from the "
                                      "IL".format(first["resource"], first["via"]), 0 if trusted else 15,
                                      "resource " + first["resource"]))

    decompiled: Dict[str, Any] = {"status": "disabled"}
    if decompile_seconds:
        decompiled = decompile.run(config, sample, out_dir / "decompiled.cs", decompile_seconds)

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
        "pixel_access": reads_pixels,
        "decoded_strings": [item.to_dict() for item in decoded["strings"]],
        "unresolved_decoders": decoded["unresolved"], "string_note": decoded["note"],
        "hidden_indicators": [{"kind": k, "value": v, "layer": i} for k, v, i in indicators],
        "decompiled": decompiled, "seconds": round(time.monotonic() - started, 2),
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
