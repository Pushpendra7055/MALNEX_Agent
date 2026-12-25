"""Coverage matrix: every family-pack rule against every known sample and layer -> ``reports\\coverage.md``."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from engine import ROOT
from engine.yara import verify
from engine.yara.builder import executable


def _case_label(case: Path) -> str:
    try:
        verdict = json.loads((case / "verdict.json").read_text(encoding="utf-8"))
        return "{0} {1}%".format(verdict.get("classification", "?"), verdict.get("confidence", "?"))
    except (OSError, ValueError):
        return "no verdict"


def _layers(case: Path) -> List[Path]:
    folders = (case / "layers", case / "dotnet" / "payloads")
    return sorted(path for folder in folders if folder.is_dir() for path in folder.glob("*.bin"))


def compute(config: Dict[str, Any], families: Optional[Path] = None, cases: Optional[Path] = None) -> Dict[str, Any]:
    families, cases = families or ROOT / "families", cases or ROOT / "cases"
    yara = executable(config)
    if yara is None:
        raise RuntimeError("yara64.exe not found")
    packs = []
    for rule_file in sorted(families.glob("*/rules.yar")):
        text = rule_file.read_text(encoding="utf-8-sig")
        packs.append({"family": rule_file.parent.name, "file": rule_file, "samples": verify.pack_samples(rule_file.parent),
                      "rules": [(name, verify.rule_tiers(text, name)) for name in verify.rule_names(text)]})
    expected: Dict[str, Tuple[str, str]] = {sha: (pack["family"], tier) for pack in packs for tier, sha, _n in pack["samples"]}
    targets: List[Dict[str, Any]] = []
    for case in sorted(item for item in cases.iterdir() if (item / "sample.bin").is_file()) if cases.is_dir() else []:
        targets.append({"id": case.name, "path": case / "sample.bin", "verdict": _case_label(case), "layers": _layers(case)})
    known = {item["id"] for item in targets}
    for sha in expected:
        if sha not in known:
            path = verify.find_sample(sha, cases)
            targets.append({"id": sha, "path": path, "verdict": "layer" if path else "NOT ON DISK", "layers": []})
    rows = []
    gaps: List[str] = []
    for target in targets:
        direct: Set[str] = set()
        inside: Set[str] = set()
        for pack in packs:
            if target["path"] is not None:
                direct |= set(verify.matching_rules(yara, pack["file"], target["path"]))
            for layer in target["layers"]:
                inside |= set(verify.matching_rules(yara, pack["file"], layer))
        family, tier = expected.get(target["id"], ("", ""))
        cells = {}
        for pack in packs:
            for name, tiers in pack["rules"]:
                due = pack["family"] == family and tier in tiers
                cells[name] = "HIT" if name in direct else ("layer" if name in inside else ("**MISS**" if due else ""))
                if due and name not in direct:
                    gaps.append("{0} should match {1} ({2} {3})".format(name, target["id"][:12], family, tier))
                if name in direct and not due:
                    cells[name] = "HIT (unlisted)" if not family else "HIT (other tier)"
        if not any(cells.values()) and target["verdict"].startswith("MALWARE"):
            gaps.append("no family rule covers {0} ({1})".format(target["id"][:12], target["verdict"]))
        rows.append({"sample": target["id"], "family": family, "tier": tier, "verdict": target["verdict"], "cells": cells})
    for pack in packs:
        tiers = {tier for _name, own in pack["rules"] for tier in own}
        for tier in sorted({item[0] for item in pack["samples"]} - tiers):
            gaps.append("family {0} has samples of tier {1} but no rule for it".format(pack["family"], tier))
    return {"rules": [name for pack in packs for name, _t in pack["rules"]], "rows": rows, "gaps": gaps}


def write(config: Dict[str, Any], out: Optional[Path] = None, **folders: Any) -> Tuple[Path, Dict[str, Any]]:
    matrix = compute(config, **folders)
    out = out or ROOT / "reports" / "coverage.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    head = ["sample", "family", "tier", "verdict"] + matrix["rules"]
    lines = ["# YARA coverage", "", "Generated {0}. HIT: the rule matches the file. layer: it matches only a statically peeled "
             "layer.".format(time.strftime("%Y-%m-%d %H:%M")), "",
             "| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for row in matrix["rows"]:
        lines.append("| " + " | ".join([row["sample"][:12], row["family"] or "-", row["tier"] or "-", row["verdict"]]
                                       + [row["cells"][name] or "-" for name in matrix["rules"]]) + " |")
    lines += ["", "## Gaps", ""] + (["- " + item for item in matrix["gaps"]] or ["None."])
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out, matrix