"""L0 hashes: whole file, PE body without overlay, imphash, TLSH, rich-header hash."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, Optional


def _digests(data: bytes) -> Dict[str, str]:
    return {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest()}


def file_hashes(path: Path) -> Dict[str, Any]:
    data = Path(path).read_bytes()
    result: Dict[str, Any] = dict(_digests(data))
    result["size"] = len(data)
    result.update(_pe_hashes(data))
    try:
        import tlsh  # optional

        value = tlsh.hash(data)
        result["tlsh"] = value if value and value != "TNULL" else None
    except ImportError:
        result["tlsh"] = None
    return result


def _pe_hashes(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"is_pe": False, "overlay_offset": None, "overlay_size": 0,
                           "sha256_no_overlay": None, "imphash": None, "rich_hash": None}
    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=True)
    except Exception:
        return out
    out["is_pe"] = True
    overlay: Optional[int] = pe.get_overlay_data_start_offset()
    if overlay is not None and overlay < len(data):
        out["overlay_offset"] = overlay
        out["overlay_size"] = len(data) - overlay
        out["sha256_no_overlay"] = hashlib.sha256(data[:overlay]).hexdigest()
    else:
        out["sha256_no_overlay"] = hashlib.sha256(data).hexdigest()
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        out["imphash"] = pe.get_imphash() or None
    except Exception:
        pass
    try:
        out["rich_hash"] = pe.get_rich_header_hash() or None
    except Exception:
        pass
    return out
