"""Child cases: which recovered executables deserve their own case, and what their verdict means for the parent.

The pipeline owns the recursion; this module only plans and combines. Nothing is executed.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ida_ai_malware_analyst_plugin.analysis import layers as peeler
from ida_ai_malware_analyst_plugin.analysis.local_unpack import CIPHER_OPS, DECODE_OPS

MAX_CHILDREN = 4
MAX_DEPTH = 2
MIN_CHILD_BYTES = 1024
MIN_CHILD_CONFIDENCE = 60
_INSTALLER = ("installer", "sfx", "cab archive", "iexpress")


def _load(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _transform(ops: Optional[Sequence[Dict[str, Any]]], method: str) -> str:
    """decrypted / decoded / carved (stored as-is or only decompressed) / unknown."""
    names = {str(op.get("op")) for op in ops or ()}
    if names & CIPHER_OPS or "xor_position" in names or "lcg_keystream_xor" in names or "xor_prev" in names:
        return "decrypted"
    if names & DECODE_OPS:
        return "decoded"
    return "carved" if ops is not None else ("decoded" if method.startswith("recipe:") else "unknown")


def candidates(case: Path) -> List[Dict[str, Any]]:
    """PE payloads of a case: ``{path, sha256, how, via}``, decrypted ones first, then the largest."""
    case = Path(case)
    found: List[Dict[str, Any]] = []
    tree = _load(case / "layers.json")
    chains = tree.get("chains", {})
    final = set(tree.get("final_payloads", []))
    for layer in tree.get("layers", []):
        if layer.get("kind") != "pe" or not layer.get("parent") and layer.get("index") == 0:
            continue
        if layer.get("index") not in final or not layer.get("file"):
            continue
        how = _transform(chains.get(str(layer["index"])), str(layer.get("method", "")))
        found.append({"path": case / "layers" / Path(str(layer["file"])).name, "sha256": layer.get("sha256"), "how": how,
                      "via": "layer {0}: {1}".format(layer["index"], layer.get("method", ""))})
    for item in _load(case / "dotnet" / "dotnet.json").get("payloads", []):
        words = set(re.findall(r"[a-z0-9_]+", str(item.get("via", "")).lower()))
        how = "decrypted" if words & CIPHER_OPS else ("decoded" if words & DECODE_OPS else "carved")
        found.append({"path": case / "dotnet" / "payloads" / Path(str(item.get("file") or "-")).name, "sha256": item.get("sha256"),
                      "how": how, "via": "resource {0} ({1})".format(item.get("resource"), item.get("via"))})
    order = {"decrypted": 0, "decoded": 1, "unknown": 2, "carved": 3}
    output, seen = [], {case.name.lower()}
    for item in found:
        try:
            data = item["path"].read_bytes()
        except OSError:
            continue
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen or digest != item["sha256"] or len(data) < MIN_CHILD_BYTES or peeler.pe_header(data) is None:
            continue
        seen.add(digest)
        output.append(dict(item, size=len(data)))
    output.sort(key=lambda item: (order[item["how"]], -item["size"]))
    return output


def plan(case: Path, peeled_summary: Optional[Dict[str, Any]] = None, depth: int = 0) -> List[Path]:
    """Files to triage as child cases (at most ``MAX_CHILDREN``; none below ``MAX_DEPTH``). ``peeled_summary`` with no
    layer at all (peel disabled) still allows recipe and .NET payloads."""
    del peeled_summary   # the case files are the source of truth: they also hold recipe and .NET outputs
    return [item["path"] for item in candidates(case)[:MAX_CHILDREN]] if depth < MAX_DEPTH else []


def child_record(case: Path, path: Path, result: Dict[str, Any]) -> Dict[str, Any]:
    """One ``combine`` input from a planned path and the pipeline's result for it."""
    match = next((item for item in candidates(case) if item["path"] == Path(path)), {})
    verdict = result.get("verdict") or {}
    return {"sha256": match.get("sha256", ""), "how": match.get("how", "unknown"), "via": match.get("via", ""),
            "case": result.get("case", ""), "classification": verdict.get("classification", ""),
            "subtype": verdict.get("subtype", ""), "confidence": verdict.get("confidence", 0), "score": verdict.get("score", 0)}


def _trusted(parent: Dict[str, Any], pe: Any) -> str:
    get = (lambda key: pe.get(key)) if isinstance(pe, dict) else (lambda key: getattr(pe, key, None))
    if pe is None:
        return "signature / installer facts missing"
    if get("signature_verified"):
        return "the parent has a verified signature"
    if any(mark in str(item).lower() for item in (get("wrappers") or ()) for mark in _INSTALLER):
        return "the parent is an installer / self-extractor"
    return ""


def combine(parent_verdict: Dict[str, Any], child_verdicts: Sequence[Dict[str, Any]], pe: Any = None) -> Dict[str, Any]:
    """A copy of the parent verdict with ``children``. It is raised to MALWARE only when a child that was decrypted or
    decoded out of an unsigned, non-installer parent is MALWARE; it is never lowered. ``pe``: the parent's PE facts
    (object or dict); without them nothing is raised."""
    output = copy.deepcopy(parent_verdict)
    children = [dict(item) for item in list(child_verdicts)[:MAX_CHILDREN]]
    output["children"] = children
    hostile = [item for item in children if item.get("classification") == "MALWARE"]
    if not hostile:
        return output
    notes = list(output.get("notes") or [])
    blocker = _trusted(parent_verdict, pe)
    usable = [item for item in hostile if item.get("how") in ("decrypted", "decoded")
              and int(item.get("confidence") or 0) >= MIN_CHILD_CONFIDENCE]
    best = max(usable or hostile, key=lambda item: int(item.get("confidence") or 0))
    text = "embedded {0} ({1}, {2}) is MALWARE: {3} {4}%".format(
        str(best.get("sha256"))[:12], best.get("how"), best.get("via"), best.get("subtype") or "?", best.get("confidence"))
    if output.get("classification") == "MALWARE":
        output["notes"] = notes + [text]
        return output
    if blocker or not usable:
        output["notes"] = notes + [text + "; verdict not raised: " + (blocker or "it was only carved, or below {0}%".format(
            MIN_CHILD_CONFIDENCE))]
        return output
    before = "{0} {1}%".format(output.get("classification") or "?", output.get("confidence", "?"))
    confidence = min(95, int(best["confidence"]))
    score = max(int(output.get("score") or 0), 80 if int(best.get("score") or 0) >= 80 else 65)
    label = "Malicious" if score >= 80 else "Likely malicious"
    subtype = "Dropper / loader" + (" - {0}".format(best["subtype"]) if best.get("subtype") else "")
    output.update({
        "classification": "MALWARE", "subtype": subtype, "confidence": confidence, "score": score,
        "band": "malicious" if score >= 80 else "likely_malicious", "band_label": label, "raised_by_child": best.get("sha256"),
        "headline": "VERDICT: {0} ({1}/100) | MALWARE / {2} - confidence {3}%".format(label, score, subtype, confidence),
        "evidence": list(output.get("evidence") or []) + ["[+30] " + text],
        "notes": notes + ["raised from {0} by child case {1}".format(before, str(best.get("sha256"))[:12])]})
    return output


def depth_of(chain: Sequence[str]) -> Tuple[int, bool]:
    """(depth, may recurse) for a list of ancestor SHA-256 values; a repeated hash stops the recursion."""
    return len(chain), len(chain) < MAX_DEPTH and len(set(chain)) == len(chain)