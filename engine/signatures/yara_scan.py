"""L1 family rule scan: Malpedia + user rules + family packs (families\\*\\rules.yar).

Wraps the vendored ``rule_pack`` scanner with an explicit rule-file list, so the
IDA plugin's per-user folder is never read. Family-pack hits count as the
analyst's own rules (strong family evidence).
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Tuple

from engine import ROOT
from ida_ai_malware_analyst_plugin.analysis import rule_pack


def rule_files(config: Dict[str, Any]) -> List[Path]:
    files: List[Path] = []
    for entry in config.get("tools", {}).get("yara_rules", []):
        path = Path(entry) if Path(entry).is_absolute() else ROOT / entry
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(sorted(p for p in path.rglob("*") if p.suffix.lower() in (".yar", ".yara") and p.is_file()))
    return list(dict.fromkeys(files))


def disabled_names(files: List[Path]) -> frozenset:
    names = set()
    for folder in {item.parent for item in files}:
        try:
            lines = (folder / "disabled.txt").read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        names.update(line.split("#", 1)[0].strip().lower() for line in lines if line.split("#", 1)[0].strip())
    return frozenset(names)


def _family_pack_names(files: List[Path]) -> set:
    family_dir = (ROOT / "families").resolve()
    return {p.name for p in files if family_dir in p.resolve().parents}


def _technique_rules(files: List[Path]) -> set:
    """Rule names of the packs whose features.json says ``kind: technique``: they never name a family."""
    names = set()
    for path in files:
        try:
            if json.loads((path.parent / "features.json").read_text(encoding="utf-8-sig")).get("kind") == "technique":
                names.update(re.findall(r"(?m)^\s*(?:private\s+|global\s+)*rule\s+(\w+)", path.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError, AttributeError):
            continue
    return names


def _mark(hit: rule_pack.RuleHit, own: bool, technique: set) -> rule_pack.RuleHit:
    return replace(hit, user=hit.user or own, technique=hit.rule in technique)


def scan(config: Dict[str, Any], sample: Path) -> rule_pack.RulePackScan:
    yara = Path(config["tools"]["yara"])
    files = rule_files(config)
    result = rule_pack.scan(yara if yara.is_file() else None, files, str(sample))
    result = rule_pack.without_disabled(result, disabled_names(files))
    family_names = _family_pack_names(files)
    technique = _technique_rules(files)
    hits = tuple(_mark(hit, hit.source in family_names, technique) for hit in sorted(result.hits, key=lambda hit: hit.source not in family_names))   # a pack names the family best
    return rule_pack.RulePackScan(hits, result.note, result.rule_files)


def scan_layers(config: Dict[str, Any], peel_result: Any, known_families: set) -> Tuple[tuple, List[str]]:
    """Same rule files over the peeled layers (vendored ``local_unpack.rescan``); family-pack hits are "user"."""
    from ida_ai_malware_analyst_plugin.analysis import local_unpack

    yara = Path(config["tools"]["yara"])
    files = rule_files(config)
    hits, lines = local_unpack.rescan(peel_result, yara if yara.is_file() else None, files, disabled_names(files),
                                      known_families)
    family_names = _family_pack_names(files)
    technique = _technique_rules(files)
    marked = tuple(_mark(hit, hit.source.split(" in layer ", 1)[0] in family_names, technique) for hit in hits)
    return marked, lines
