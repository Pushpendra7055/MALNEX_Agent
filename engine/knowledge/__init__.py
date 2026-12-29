"""Learned knowledge: what an AI investigation (or the analyst) found, saved as *data* so the local engine handles the
next sample of the kind without the AI.

    knowledge\\rules\\<id>.json     detection rules  (engine.knowledge.rules)   -> static findings before the L3 verdict
    knowledge\\recipes\\<id>.json   decode recipes with a detector (engine.knowledge.recipes) -> decoded children

Every entry is pending until ``knowledge_tool.py verify`` shows it fires on its own case(s) and on no benign case, and the
analyst runs ``knowledge_tool.py activate``. Only active entries run in the pipeline. No entry holds code: a rule is a set
of markers, a recipe is the vendored recipe ops (no eval).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / "knowledge"
KINDS = ("rules", "recipes")
ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,63}$")


def folder(kind: str) -> Path:
    return FOLDER / kind


def entries(kind: str, status: Optional[str] = "active") -> Iterator[Tuple[Path, Dict[str, Any]]]:
    base = folder(kind)
    if not base.is_dir():
        return
    for path in sorted(base.glob("*.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(value, dict) and (status is None or value.get("status") == status):
            yield path, value


def save(kind: str, value: Dict[str, Any]) -> Path:
    if not ID.match(str(value.get("id", ""))):
        raise ValueError("id must be 3-64 characters of a-z 0-9 _ . -")
    base = folder(kind)
    base.mkdir(parents=True, exist_ok=True)
    path = base / "{0}.json".format(value["id"])
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def benign_cases(cases_dir: Optional[Path] = None) -> List[Path]:
    """Cases the engine called CLEAN (or the analyst listed in config ``knowledge.benign_cases``): a learned entry must
    not fire on any of them."""
    from engine.config import read_raw

    cases_dir = cases_dir or ROOT / "cases"
    listed = [str(item).lower() for item in ((read_raw().get("knowledge") or {}).get("benign_cases") or ())]
    found = []
    for verdict in sorted(cases_dir.glob("*/verdict.json")):
        try:
            final = json.loads(verdict.read_text(encoding="utf-8")).get("final")
        except (OSError, ValueError):
            continue
        name = verdict.parent.name.lower()
        if final == "CLEAN" or any(name.startswith(item) for item in listed):
            found.append(verdict.parent)
    return found
