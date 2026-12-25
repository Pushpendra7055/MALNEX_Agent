"""Engine tools for an AI session (design section 4). The AI proposes; these run locally and return facts.

No tool writes to the sample or executes anything from it. Outputs are saved read-only under ``cases\\<sha>\\ai``.
"""

from __future__ import annotations

import hashlib
import json
import stat
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ida_ai_malware_analyst_plugin.analysis import deobfuscation as deob
from ida_ai_malware_analyst_plugin.analysis import layers, recipes

#: Recipe addresses at or above this value are file offsets (``source.kind = "offset"``).
OFFSET_BASE = 1 << 60


def byte_reader(sample: Path) -> Callable[[int, int], Optional[bytes]]:
    """Reads virtual addresses of the mapped PE, or raw file offsets (``OFFSET_BASE + offset``)."""
    data = sample.read_bytes()
    image: List[Any] = []

    def read(address: int, size: int) -> Optional[bytes]:
        if address >= OFFSET_BASE:
            blob = data[address - OFFSET_BASE:address - OFFSET_BASE + size]
            return blob if len(blob) == size else None
        if not image:
            import pefile

            pe = pefile.PE(data=data, fast_load=True)
            image.extend((int(pe.OPTIONAL_HEADER.ImageBase), pe.get_memory_mapped_image()))
        start = address - image[0]
        blob = bytes(image[1][start:start + size]) if start >= 0 else b""
        return blob if len(blob) == size else None

    return read


def _save(case: Path, label: str, blob: bytes) -> str:
    folder = case / "ai"
    folder.mkdir(exist_ok=True)
    path = folder / "{0}_{1}.bin".format(label, hashlib.sha256(blob).hexdigest()[:12])
    if not path.is_file():
        path.write_bytes(blob)
        path.chmod(stat.S_IREAD)
    return str(path)


def run_recipe(case: Path, text: str, sample: Optional[Path] = None) -> Dict[str, Any]:
    """Recipe JSON; besides the vendored sources, ``{"kind": "offset", "offset": N, "size": N}`` reads the file."""
    try:
        value = json.loads(text)
    except ValueError as exc:
        raise ValueError("recipe is not JSON: {0}".format(exc))
    source = value.get("source") if isinstance(value, dict) else None
    if isinstance(source, dict) and source.get("kind") == "offset":
        if "layer" in source:
            raise ValueError("an offset in a layer needs: recipe_tool.py run <case> <recipe.json>")
        offset = source.get("offset")
        offset = int(offset, 0) if isinstance(offset, str) else offset
        if not isinstance(offset, int) or isinstance(offset, bool) or not 0 <= offset < OFFSET_BASE:
            raise ValueError("source.offset must be a file offset")
        value = dict(value, source={"kind": "address", "address": "0x{0:X}".format(OFFSET_BASE + offset), "size": source.get("size")})
    recipe = recipes.parse_recipe(value)
    result = recipes.run_recipe(recipe, byte_reader(sample or case / "sample.bin"))
    out = dict(result.to_dict(), name=recipe.name, summary=recipes.recipe_summary(recipe))
    if result.ok:
        out["sha256"] = hashlib.sha256(result.output).hexdigest()
        out["file"] = _save(case, "recipe", result.output)
    return out


def resolve_api_hash(value: int, algorithm: str = "") -> List[Dict[str, str]]:
    algorithms = (algorithm,) if algorithm else deob.HASH_ALGORITHMS
    names = deob.known_api_names()
    found = []
    for name in algorithms:
        api = deob.resolve_api_hash(value, name, names)
        if api:
            found.append({"algorithm": name, "api": api})
    return found


def brute_xor(case: Path, address: int, size: int, is_offset: bool = False) -> List[Dict[str, Any]]:
    """Single-step keys (xor / add / sub / rol / ror / position xor), ranked by how text-like the output is."""
    if not 1 <= size <= deob.MAX_INPUT_BYTES:
        raise ValueError("size must be 1..{0}".format(deob.MAX_INPUT_BYTES))
    data = byte_reader(case / "sample.bin")(OFFSET_BASE + address if is_offset else address, size)
    if data is None:
        raise ValueError("those bytes are not in the sample")
    return [{"recipe": recipes.recipe_summary(recipe), "score": score, "preview": preview}
            for recipe, score, preview in recipes.brute_force_recipes(data)]


def simplify_mba(expression: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"input": expression, "simplified": deob.simplify_mba(expression)}
    try:
        out["constant"] = "0x{0:X}".format(deob.evaluate_constant_expression(expression))
    except ValueError:
        out["constant"] = None
    return out


def carve_pe(case: Path) -> List[Dict[str, Any]]:
    """Every MZ / PE image inside the sample, beyond the file's own header."""
    data = (case / "sample.bin").read_bytes()
    found = []
    position = data.find(b"MZ", 1)
    while position >= 0 and len(found) < 32:
        if layers.pe_header(data[position:position + 4096]) is not None:
            blob = data[position:]
            size = min(max(layers._pe_extent(blob), 0), len(blob)) or len(blob)
            found.append({"offset": "0x{0:X}".format(position), "size": size, "sha256": hashlib.sha256(blob[:size]).hexdigest(),
                          "detail": layers.classify(blob[:size])[1], "file": _save(case, "carved", blob[:size])})
        position = data.find(b"MZ", position + 2)
    return found


def yara_verify(config: Dict[str, Any], rules: Path, family_dir: Path, tier: str = "", corpus: bool = True) -> List[Dict[str, Any]]:
    from engine.yara import verify

    path = rules.resolve()
    return [item.to_dict() for item in verify.check_text(config, path.read_text(encoding="utf-8-sig"), family_dir, tier,
                                                         replacing=[path], corpus=corpus)]