"""Static unpacking of a whole packed executable, and the record of unpacked images (static or ``[DYNAMIC]``).

Static only here: ``upx -d`` decompresses a copy of the file; nothing is loaded or executed. Packers UPX cannot read
(custom stubs, protectors) need a recipe (``recipe_tool.py``, skill ``unpack``) or ``mal_unpack`` behind the gate
(``engine.unpack.dynamic``, ``unpack_tool.py dynamic``).

Every unpacked image is saved read-only as ``cases\\<sha256>\\unpacked\\<method>_<sha12>.bin`` and listed in
``unpacked\\unpacked.json``; ``engine.unpack.children`` triages them as child cases with ``how = "unpacked"``: the
image is the same program without its packer, so its verdict is the parent's (never lowered).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from ida_ai_malware_analyst_plugin.analysis import layers as peeler

FOLDER = "unpacked"
INDEX = "unpacked.json"
UPX_SECONDS = 120
MAX_BYTES = 256 * 1024 * 1024


def _sections(data: bytes) -> List[Dict[str, Any]]:
    """Section headers ``{name, at, vsize, raw_size, flags}`` (``at``: file offset of the 8-byte name)."""
    header = peeler.pe_header(data)
    if header is None:
        return []
    pe = header[0]
    count = struct.unpack_from("<H", data, pe + 6)[0]
    optional = struct.unpack_from("<H", data, pe + 20)[0]
    first = pe + 24 + optional
    found = []
    for index in range(min(count, 96)):
        at = first + 40 * index
        if at + 40 > len(data):
            break
        name = data[at:at + 8].rstrip(b"\0").decode("latin-1")
        vsize, _rva, raw_size = struct.unpack_from("<III", data, at + 8)
        flags = struct.unpack_from("<I", data, at + 36)[0]
        found.append({"name": name, "at": at, "vsize": vsize, "raw_size": raw_size, "flags": flags})
    return found


def upx_signs(data: bytes) -> Dict[str, Any]:
    """Why the file looks UPX-packed: ``{named, magic, layout}``; all False when it does not."""
    sections = _sections(data)
    named = any(item["name"].upper().startswith("UPX") for item in sections)
    magic = b"UPX!" in data[:0x1000]
    # renamed sections: an empty first section reserving the unpacked image, then the packed code, executable both
    layout = (len(sections) >= 2 and sections[0]["raw_size"] == 0 and sections[0]["vsize"] > 0
              and all(item["flags"] & 0x20000000 for item in sections[:2]))
    return {"named": named, "magic": magic, "layout": layout and (magic or named)}


def is_upx(data: bytes) -> bool:
    signs = upx_signs(data)
    return bool(signs["named"] or signs["magic"])


def _restore_names(data: bytes) -> Optional[bytes]:
    """The file with its first two sections renamed back to UPX0 / UPX1 (a common anti-unpack edit), or None."""
    sections = _sections(data)
    if len(sections) < 2 or sections[0]["name"] == "UPX0" and sections[1]["name"] == "UPX1":
        return None
    fixed = bytearray(data)
    for item, name in zip(sections[:2], (b"UPX0", b"UPX1")):
        fixed[item["at"]:item["at"] + 8] = name.ljust(8, b"\0")
    return bytes(fixed)


def _upx_decompress(upx: str, data: bytes, work: Path) -> "tuple[Optional[bytes], str]":
    source, target = work / "packed.bin", work / "unpacked.bin"
    source.write_bytes(data)
    if target.exists():
        target.unlink()
    try:
        done = subprocess.run([upx, "-d", "-q", "-o", str(target), str(source)], cwd=str(work), stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, errors="replace", timeout=UPX_SECONDS)
    except subprocess.TimeoutExpired:
        return None, "upx timed out"
    message = (done.stderr or done.stdout).strip().splitlines()
    if done.returncode != 0 or not target.is_file():
        return None, message[-1][:300] if message else "upx exit {0}".format(done.returncode)
    output = target.read_bytes()
    if peeler.pe_header(output) is None:
        return None, "upx output is not a PE"
    return output, "ok"


def load_index(case: Path) -> List[Dict[str, Any]]:
    try:
        value = json.loads((Path(case) / FOLDER / INDEX).read_text(encoding="utf-8"))
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
    except (OSError, ValueError):
        return []


def forget(case: Path, method: str) -> int:
    """Remove the images of one method from the case (an older emulator's, to be made again). Returns how many."""
    folder = Path(case) / FOLDER
    index = load_index(case)
    gone = [item for item in index if item.get("method") == method]
    for item in gone:
        path = folder / Path(str(item.get("file") or "-")).name
        if path.is_file():
            path.chmod(stat.S_IWRITE)
            path.unlink()
    if gone:
        (folder / INDEX).write_text(json.dumps([item for item in index if item not in gone], indent=2), encoding="utf-8")
    return len(gone)


def register(case: Path, data: bytes, method: str, via: str, tag: str = "",
             extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Save an unpacked image (read-only) and list it in the index; an image already listed is kept."""
    folder = Path(case) / FOLDER
    folder.mkdir(exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()
    entry = {"file": "{0}_{1}.bin".format(method, digest[:12]), "sha256": digest, "size": len(data), "method": method,
             "via": via, "tag": tag}
    entry.update(extra or {})
    path = folder / entry["file"]
    if not path.is_file():
        path.write_bytes(data)
        path.chmod(stat.S_IREAD)
    index = [item for item in load_index(case) if item.get("sha256") != digest] + [entry]
    (folder / INDEX).write_text(json.dumps(index, indent=2), encoding="utf-8")
    return dict(entry, path=str(path))


def upx(config: Dict[str, Any], case: Path, data: Optional[bytes] = None) -> Dict[str, Any]:
    """``upx -d`` on a copy of the case's sample: ``{status, unpacked?, tried}``. Static: UPX only decompresses."""
    case = Path(case)
    data = (case / "sample.bin").read_bytes() if data is None else data
    tool = str((config.get("tools") or {}).get("upx") or "")
    if not tool:
        return {"status": "skipped: upx not found (run setup.bat, part upx)"}
    if len(data) > MAX_BYTES:
        return {"status": "skipped: larger than {0} MiB".format(MAX_BYTES >> 20)}
    tried: List[str] = []
    work = Path(tempfile.mkdtemp(prefix="malnex_upx_"))
    try:
        for label, blob in (("as is", data), ("section names restored to UPX0/UPX1", _restore_names(data))):
            if blob is None:
                continue
            output, message = _upx_decompress(tool, blob, work)
            tried.append("{0}: {1}".format(label, message))
            if output is not None:
                entry = register(case, output, "upx", "upx -d ({0}, static)".format(label))
                return {"status": "unpacked", "unpacked": entry, "tried": tried}
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return {"status": "failed", "tried": tried}


def auto(config: Dict[str, Any], case: Path) -> Dict[str, Any]:
    """The static unpackers that apply to this sample, run during the triage. ``{}`` when none applies."""
    case = Path(case)
    try:
        data = (case / "sample.bin").read_bytes()
    except OSError:
        return {}
    if peeler.pe_header(data) is None or not is_upx(data):
        return {}
    if any(item.get("method") == "upx" for item in load_index(case)) and (case / FOLDER).is_dir():
        return {"status": "unpacked (earlier run)", "packer": "UPX"}
    try:
        result = upx(config, case, data)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:   # never stops the triage
        result = {"status": "error: {0}: {1}".format(type(exc).__name__, exc)}
    result["packer"] = "UPX"
    return result
