"""Name the compiler toolchain from case facts, using the signals in profiles\\<toolchain>.json (design.md section 6)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from engine import ROOT

PROFILES = ROOT / "profiles"
MAX_DATA = 64 * 1024 * 1024
#: signals of these toolchains win over the C runtime that is linked underneath them
_OVER_C = ("dotnet", "go", "rust", "delphi", "nim", "vb6", "autoit", "pyinstaller")
_C = ("msvc", "mingw")


def load_profiles(folder: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    profiles = {}
    for path in sorted((folder or PROFILES).glob("*.json")):
        profile = json.loads(path.read_text(encoding="utf-8-sig"))
        profiles[str(profile.get("toolchain") or path.stem)] = profile
    return profiles


def _names(items: Any, key: str = "name") -> List[str]:
    out = []
    for item in items or ():
        value = item.get(key) if isinstance(item, dict) else item
        if isinstance(value, str):
            out.append(value)
    return out


def _count(pattern: str, values: Iterable[str]) -> int:
    compiled = re.compile(pattern)
    return sum(1 for value in values if compiled.search(value))


def detect(facts: Dict[str, Any], overview: Optional[Dict[str, Any]] = None, data: Optional[bytes] = None,
           folder: Optional[Path] = None) -> Dict[str, Any]:
    """{toolchain, confidence (0-1), evidence, profile, also, names_available}. ``data``: the sample's bytes, optional.

    toolchain is "unknown" when nothing matches. ``also`` lists weaker toolchains, for example MSVC under Rust.
    """
    facts, overview = facts or {}, overview or {}
    pe, extras = facts.get("pe") or {}, facts.get("pe_extras") or {}
    profiles = load_profiles(folder)
    imports = [item for item in overview.get("imports") or () if isinstance(item, dict)]
    dlls = {re.sub(r"\.dll$", "", str(item.get("dll", "")).lower()) for item in imports}
    symbols = {"{0}!{1}".format(re.sub(r"\.dll$", "", str(item.get("dll", "")).lower()), item.get("name")) for item in imports}
    functions = _names(overview.get("functions"))
    sections = set(_names(pe.get("sections"))) | set(_names(overview.get("sections"))) | set(_names(overview.get("segments")))
    resources = [str(value) for item in pe.get("resources") or () for value in (item.values() if isinstance(item, dict) else [item])
                 if isinstance(value, (str, int))]
    raw = data[:MAX_DATA] if data else b""
    pdbs = " ".join(str(item) for item in extras.get("pdb_paths") or ()).encode("utf-8", "replace")

    def hit(signal: Dict[str, Any]) -> bool:
        source, pattern = signal.get("source"), signal.get("pattern")
        if source == "rich":
            return bool(extras.get("rich") or (pe.get("has_rich_header") and not extras))
        if source == "rich_unparsed":
            return bool(pe.get("has_rich_header") and extras and not extras.get("rich"))
        if source == "flag":
            return bool(pe.get(pattern))
        if source == "facts":
            return bool(facts.get(pattern))
        if source == "function":
            return _count(pattern, functions) >= int(signal.get("minimum", 1))
        if source == "import_dll":
            return _count(pattern, dlls) > 0
        if source == "import_set":
            return set(pattern) <= symbols
        if source == "section":
            return _count(pattern, sections) > 0
        if source == "section_set":
            return set(pattern) <= sections
        if source == "resource":
            return _count(pattern, resources) > 0
        if source == "export_dll":
            return bool(re.search(pattern, str(pe.get("export_dll_name") or "")))
        if source == "data":
            needle = pattern.encode("latin-1")
            return needle in raw or needle in pdbs
        if source == "data_hex":
            return bytes.fromhex(pattern) in raw
        if source == "data_regex":
            return bool(re.search(pattern.encode("latin-1"), raw, re.S) or re.search(pattern.encode("latin-1"), pdbs, re.S))
        return False

    scores: Dict[str, float] = {}
    evidence: Dict[str, List[str]] = {}
    for name, profile in profiles.items():
        for signal in profile.get("detect", []):
            if hit(signal):
                scores[name] = scores.get(name, 0.0) + float(signal.get("weight", 1))
                evidence.setdefault(name, []).append(str(signal.get("evidence", "")))
    ranked = sorted(scores, key=lambda item: -scores[item])
    choice = ranked[0] if ranked else ""
    if choice in _C:
        choice = next((name for name in ranked if name in _OVER_C and scores[name] >= 3), choice)
    if not choice or scores[choice] < 2:
        return {"toolchain": "unknown", "confidence": 0.0, "evidence": evidence.get(choice, []), "profile": "", "also": ranked, "names_available": False}
    regex = str(profiles[choice].get("library_id", {}).get("regex") or r"(?!)")
    return {"toolchain": choice, "confidence": round(min(1.0, scores[choice] / 6.0), 2), "evidence": evidence[choice],
            "profile": "profiles/{0}.json".format(choice), "also": [name for name in ranked if name != choice],
            # False: stripped or garbled; code origin has only its structural fallback (design section 6)
            "names_available": choice == "dotnet" or _count(regex, functions) > 0}