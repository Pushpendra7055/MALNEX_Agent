"""When L4 may run (design.md section 4). Nothing else starts an AI call."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from engine.analysis import final_verdict

DECODER_SIGNALS = {"decoder", "crypto", "api_hashing"}
_FILLER = re.compile(r"^[A-Za-z]{1,2}\d{1,3}$")
_RUN_STYLE = re.compile(r"^(run|start|main|entry|exec|execute|go|init|launch|work|load)$", re.I)
_LOADERS = {"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getprocaddress"}


def _exports(facts: Dict[str, Any]) -> List[str]:
    return [str(item.get("name") or "") for item in ((facts.get("pe") or {}).get("exports") or ()) if isinstance(item, dict)]


def side_load_shape(facts: Dict[str, Any], overview: Dict[str, Any]) -> str:
    """Why an unsigned DLL looks like a side-load stand-in ("" when it does not)."""
    pe = facts.get("pe") or {}
    if not pe.get("is_dll") or pe.get("signature_verified"):
        return ""
    if any(item.get("category") == "side_loading" for item in facts.get("static_findings") or () if isinstance(item, dict)):
        return "exports the API of another library"
    names = [name for name in _exports(facts) if name]
    filler = [name for name in names if _FILLER.match(name)]
    if len(filler) >= 3:
        return "filler exports ({0})".format(", ".join(filler[:5]))
    imports = {str(item.get("name") or "").lower() for item in overview.get("imports") or () if isinstance(item, dict)}
    run = [name for name in names if _RUN_STYLE.match(name)]
    if run and {"getprocaddress"} <= imports and imports & _LOADERS - {"getprocaddress"} and len(names) <= 3:
        return "a {0}() export next to LoadLibrary / GetProcAddress".format(run[0])
    return ""


def evaluate(verdict: Dict[str, Any], facts: Dict[str, Any], overview: Dict[str, Any], config: Dict[str, Any],
             analyst_request: bool = False) -> List[str]:
    """The triggers that hold, as readable reasons; empty = the local verdict stands and the AI stays out."""
    reasons: List[str] = []
    low, high = (config.get("ai", {}).get("verdict_trigger_band") or [40, 79])[:2]
    score = int(verdict.get("score") or 0)
    label = str(verdict.get("classification") or "")
    if low <= score <= high:
        reasons.append("borderline score {0} (band {1}-{2})".format(score, low, high))
    hidden = final_verdict.hidden_reason(verdict, facts)
    if hidden:
        reasons.append("payload not visible: " + hidden)
    payloads = verdict.get("final_payloads") or (facts.get("layers") or {}).get("final_payloads")
    decoders = [item for item in overview.get("functions") or () if set(item.get("signals") or ()) & DECODER_SIGNALS
                and item.get("origin") in ("author", "unknown") and not item.get("library")]
    if decoders and not payloads and not (verdict.get("family_config") or facts.get("family_config")):
        reasons.append("{0} decoder / crypto / API-hashing function(s) without a recipe, first 0x{1:X}".format(
            len(decoders), int(decoders[0]["address"])))
    if label == "MALWARE" and not verdict.get("family_rules") and not verdict.get("family_hints"):
        reasons.append("MALWARE of unknown family: needs a report and a name")
    shape = side_load_shape(facts, overview)
    if shape and label != "MALWARE":
        reasons.append("unsigned DLL shaped like a side-load stand-in: " + shape)
    if analyst_request:
        reasons.append("requested by the analyst")
    return reasons