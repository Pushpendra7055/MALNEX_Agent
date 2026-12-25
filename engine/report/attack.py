"""ATT&CK techniques, only where the case holds the evidence: an API combination in one author function
(vendored ``COMBINATION_RULES``, strong matches only) or a scored evidence line of the local verdict."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from engine.analysis.final_verdict import weights
from ida_ai_malware_analyst_plugin.analysis.api_catalog import detect_combinations

_EVIDENCE = (
    (re.compile(r"side-loading", re.I), "T1574.002", "Hijack Execution Flow: DLL Side-Loading"),
    (re.compile(r"hashed API resolution|API hash|export-table walking", re.I), "T1027.007", "Obfuscated Files: Dynamic API Resolution"),
    (re.compile(r"claims to be from|masquerad", re.I), "T1036.005", "Masquerading: Match Legitimate Name or Location"),
    (re.compile(r"statically decrypted|decoded out of|encrypted .*assembly", re.I), "T1140", "Deobfuscate/Decode Files or Information"),
    (re.compile(r"known packer|high-entropy executable", re.I), "T1027.002", "Obfuscated Files: Software Packing"),
    (re.compile(r"UAC bypass", re.I), "T1548.002", "Abuse Elevation Control: Bypass UAC"),
    (re.compile(r"service installation", re.I), "T1543.003", "Create or Modify System Process: Windows Service"),
    (re.compile(r"HTTP communication", re.I), "T1071.001", "Application Layer Protocol: Web Protocols"),
    (re.compile(r"keylog", re.I), "T1056.001", "Input Capture: Keylogging"),
    (re.compile(r"scheduled task", re.I), "T1053.005", "Scheduled Task"),
    (re.compile(r"PowerShell", re.I), "T1059.001", "Command and Scripting Interpreter: PowerShell"),
)


def techniques(verdict: Dict[str, Any], overview: Dict[str, Any]) -> List[Dict[str, str]]:
    """``[{id, name, evidence, tag}]``; empty for a file that is neither MALWARE nor PUP."""
    if verdict.get("final") not in ("MALWARE", "PUP"):
        return []
    found: Dict[str, Dict[str, str]] = {}
    for weight, text in weights(verdict.get("evidence")):
        for pattern, code, name in _EVIDENCE:
            if weight > 0 and pattern.search(text):
                found.setdefault(code, {"id": code, "name": name, "evidence": text[:200], "tag": "INFERRED"})
    for item in overview.get("functions") or ():
        if item.get("library") or item.get("thunk") or item.get("origin") not in ("author", "unknown"):
            continue
        apis = item.get("imports_called") or ()
        if not apis:
            continue
        for signal in detect_combinations(apis, item.get("strings") or ()):
            if signal.strength == "strong" and signal.mitre_technique:
                found.setdefault(signal.mitre_technique, {
                    "id": signal.mitre_technique, "name": signal.label,
                    "evidence": "0x{0:X} {1} calls {2}".format(int(item["address"]), item.get("name", ""), ", ".join(signal.matched_apis[:5])),
                    "tag": "CONFIRMED"})
    return sorted(found.values(), key=lambda item: item["id"])