"""L1b: static layer peel of the case copy (vendored ``layers`` / ``local_unpack``). No AI, nothing executed.

Writes ``cases\\<sha256>\\layers\\layer_<n>_<kind>.bin`` (read-only) and ``layers.json`` (layer tree,
reproducible recipe chains, indicators per layer), rescans the layers with the L1 rule files and
returns findings / rule hits for the L3 verdict.
"""

from __future__ import annotations

import json
import stat
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Dict, List, Tuple

from ida_ai_malware_analyst_plugin.analysis import layers as peeler
from ida_ai_malware_analyst_plugin.analysis import local_unpack

MAX_WRITTEN_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class PeelStep:
    unpack: local_unpack.LocalUnpack
    summary: Dict[str, Any]


def _trusted(pe: Any) -> bool:
    wrappers = " ".join(str(item).lower() for item in (getattr(pe, "wrappers", ()) or ()))
    return bool(getattr(pe, "signature_verified", False)) or any(
        word in wrappers for word in ("installer", "sfx", "cab archive", "iexpress"))


def run(config: Dict[str, Any], sample: Path, case: Path, pe: Any, known_families: set) -> PeelStep:
    from engine.signatures import yara_scan

    settings = config.get("peel", {}) if isinstance(config.get("peel", {}), dict) else {}
    if settings.get("enabled", True) is False:
        return PeelStep(local_unpack.LocalUnpack(note="layer peel disabled (config peel.enabled = false)"), {})
    budget = float(settings.get("time_budget_seconds", 60))
    keys = [bytes.fromhex(item) for item in settings.get("keys_hex", []) if isinstance(item, str)]
    started = time.monotonic()
    data = sample.read_bytes()[:local_unpack.MAX_FILE_BYTES]
    result = peeler.peel(data, keys=keys, time_budget=budget)
    summary = local_unpack.summarize(result, _trusted(pe))
    hits, lines = yara_scan.scan_layers(config, result, known_families)
    unpack = replace(summary, rule_hits=hits, lines=tuple((list(lines) + list(summary.lines))[:local_unpack.MAX_LINES]))

    folder = case / "layers"
    folder.mkdir(exist_ok=True)
    written: Dict[int, str] = {}
    total = 0
    for layer in result.layers[1:]:
        if total + layer.size > MAX_WRITTEN_BYTES:
            break
        target = folder / "layer_{0}_{1}.bin".format(layer.index, layer.kind)
        if not target.is_file():
            target.write_bytes(layer.data)
            target.chmod(stat.S_IREAD)
        written[layer.index] = target.name
        total += layer.size
    tree = result.to_dict()
    for entry in tree["layers"]:
        entry["file"] = written.get(entry["index"], "")
    tree.update({"seconds": round(time.monotonic() - started, 2), "note": unpack.note,
                 "rule_hits": [{"rule": hit.rule, "family": hit.family, "source": hit.source} for hit in hits],
                 "findings": [{"category": f.category, "weight": f.weight, "description": f.description} for f in unpack.findings]})
    (case / "layers.json").write_text(json.dumps(tree, indent=2), encoding="utf-8")
    summary_out = {"layers": len(result.layers), "final_payloads": [
        {"layer": index, "kind": kind, "sha256": sha, "via": how, "file": written.get(index, "")}
        for index, kind, sha, how in unpack.payloads],
        "hidden_indicators": [{"kind": k, "value": v, "layer": i} for k, v, i in unpack.indicators],
        "rule_hits": tree["rule_hits"], "note": unpack.note, "seconds": tree["seconds"]}
    return PeelStep(unpack, summary_out)
