"""Indicators of one case, with where each was found; JSON and CSV export (CSV formula injection neutralised)."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from ida_ai_malware_analyst_plugin.analysis import iocs, layers

NOT_EXPORTED = {"api_resolved", "crypto_constant", "hash_constant", "command", "file_path"}
MAX_EXPORT = 500
_URL_TEXT = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s\"'<>`]+")
_IP_TEXT = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def defang_text(text: Any) -> str:
    """Free text with every URL and IPv4 address made non-clickable."""
    value = _URL_TEXT.sub(lambda match: iocs.defang("url", match.group()), str(text))
    return _IP_TEXT.sub(lambda match: match.group().replace(".", "[.]"), value)


def _json(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def family_config(case: Path, verdict: Dict[str, Any], facts: Dict[str, Any]) -> Dict[str, Any]:
    """What a family pack's static extractor recovered, wherever the router recorded it."""
    for value in (verdict.get("family_config"), facts.get("family_config"), (verdict.get("family_pack") or {}).get("config")
                  if isinstance(verdict.get("family_pack"), dict) else None):
        if isinstance(value, dict) and value:
            return value
    return _json(case / "family_config.json")


def _leaves(value: Any, path: str = "") -> Iterable[Tuple[str, str]]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _leaves(item, "{0}.{1}".format(path, key).strip("."))
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _leaves(item, path)
    elif isinstance(value, str):
        yield path, value


def collect(case: Path, verdict: Dict[str, Any], facts: Dict[str, Any]) -> List[Dict[str, str]]:
    """``[{kind, value, defanged, source, tag}]``: file hashes, hidden (decoded) indicators, configuration, strings."""
    found: Dict[Tuple[str, str], Dict[str, str]] = {}

    def add(kind: str, value: str, source: str, tag: str = "CONFIRMED") -> None:
        value = str(value).strip()
        if value and len(found) < MAX_EXPORT:
            found.setdefault((kind, value.lower()), {"kind": kind, "value": value, "defanged": iocs.defang(kind, value),
                                                     "source": source, "tag": tag})

    hashes = facts.get("hashes") or {}
    for kind in ("sha256", "sha1", "md5"):
        if hashes.get(kind):
            add(kind, hashes[kind], "file")
    for path, value in _leaves(family_config(case, verdict, facts)):
        for item in iocs.extract_indicators([(None, value)]):
            if item.kind not in NOT_EXPORTED:
                add(item.kind, item.value, "family configuration: " + path)
    hidden = list(verdict.get("hidden_indicators") or ()) + list((facts.get("dotnet") or {}).get("hidden_indicators") or ())
    for item in hidden:
        if isinstance(item, dict) and item.get("value"):
            add(str(item.get("kind") or "other"), item["value"], "decoded layer {0}".format(item.get("layer", "?")))
    for item in verdict.get("indicators") or ():
        if isinstance(item, dict) and item.get("value"):
            add(str(item.get("kind") or "other"), item["value"], str(item.get("source") or "script / document"))
    for item in verdict.get("final_payloads") or ():
        if isinstance(item, dict) and item.get("sha256"):
            add("sha256", item["sha256"], "payload ({0})".format(item.get("via") or item.get("kind") or "layer"))
    raw = _json(case / "ghidra_raw.json").get("strings") or ()
    meta = _json(case / "dotnet" / "dotnet.json").get("metadata") or {}
    pairs = [(item.get("address"), item.get("value")) for item in raw if isinstance(item, dict)]
    pairs += [(None, text) for text in meta.get("user_strings") or ()]
    versions = {str(value) for pair in (facts.get("pe") or {}).get("version_info") or () for value in (pair if isinstance(pair, (list, tuple)) else [pair])}
    for item in iocs.extract_indicators(pairs):
        if item.kind in NOT_EXPORTED or item.confidence < 0.45 or (item.kind == "url" and layers._NAMESPACE_URL.match(item.value)):
            continue
        if item.kind == "suspicious_command" and len(item.value) < 6:
            continue   # a bare "cmd" is not an indicator
        if item.kind == "ipv4" and (item.value in versions or item.value.endswith(".0")):
            continue   # version numbers, not addresses
        where = "string at 0x{0:X}".format(item.source_address) if item.source_address is not None else "string in the .NET code"
        add(item.kind, item.value, where, "INFERRED")   # stored in the file; use not proven
    return list(found.values())


def csv_cell(value: Any) -> str:
    """Spreadsheet programs run cells that start with these characters as formulas."""
    text = str(value).replace("\r", " ").replace("\n", " ")
    return "'" + text if text.lstrip()[:1] in ("=", "+", "-", "@", "|", "%") or text[:1] == "\t" else text


def to_csv(items: Iterable[Dict[str, str]]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    fields = ("kind", "value", "defanged", "source", "tag")
    writer.writerow(fields)
    for item in items:
        writer.writerow([csv_cell(item.get(name, "")) for name in fields])
    return out.getvalue()