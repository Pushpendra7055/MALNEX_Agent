"""Rule builder: the vendored ``yara_rule`` generator + ``yara_harden`` quality gate, fed from Ghidra / the IL.

``build`` writes nothing outside the case folder: ``cases\\<sha256>\\yara\\{yara.json, <rule>.yar}``. The rule is
a draft for that case; it enters a family pack only through ``engine.yara.packs.promote`` (acceptance check).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from engine.yara import code_bytes
from ida_ai_malware_analyst_plugin.analysis import yara_harden, yara_rule
from ida_ai_malware_analyst_plugin.analysis.behaviour import CATEGORY_LABELS
from ida_ai_malware_analyst_plugin.analysis.code_origin import ANALYSABLE_ORIGINS
from ida_ai_malware_analyst_plugin.core import yara_tool

DECODER_FUNCTIONS = 4
CORE_FUNCTIONS = 8
MAX_SAMPLE_BYTES = 256 * 1024 * 1024
AUTHOR = "malnex (auto-generated draft)"


def executable(config: Dict[str, Any]) -> Optional[Path]:
    return yara_tool.find_yara(str(config.get("tools", {}).get("yara", "")))


def level_of(config: Dict[str, Any]) -> str:
    level = str(config.get("yara", {}).get("wildcard_level", "balanced")).lower()
    return level if level in ("exact", "balanced", "broad") else "balanced"


def _base_inputs(name: str, outcome: Any, overview: Any) -> yara_rule.YaraInputs:
    verdict = outcome.verdict
    return yara_rule.YaraInputs(
        binary_name=name, architecture=str(overview.architecture or ""), bitness=overview.bitness,
        file_type=str(overview.file_type or ""), language=str(verdict.language or "unknown"),
        classification=str(verdict.classification or ""), subtype=str(verdict.subtype or ""),
        confidence=int(verdict.confidence or 0), family_hints=tuple(verdict.family_hints or ()),
        packed_likelihood=str(getattr(outcome.packing, "packed_likelihood", "none") or "none"))


def _label(category: str) -> str:
    return CATEGORY_LABELS.get(category, category.replace("_", " "))


def native_plan(overview: Any, verdict: Any, ranked: Sequence[Any]) -> List[Tuple[int, str, str, Tuple[int, ...]]]:
    """(address, role, why, focus addresses): decoders first, then the verdict's own evidence functions."""
    by_address = {item.address: item for item in overview.functions}

    def authored(address: int) -> bool:
        item = by_address.get(address)
        return (item is not None and getattr(item, "origin", "unknown") in ANALYSABLE_ORIGINS
                and not item.is_thunk and not item.is_library)

    focus: Dict[int, Tuple[Tuple[int, ...], str]] = {}
    for item in getattr(getattr(overview, "code_signals", None), "functions", ()) or ():
        if item.crypto or item.api_hashes or item.decoded_strings:
            why = item.crypto[0][1] if item.crypto else ("API-hashing routine" if item.api_hashes else "string decoder")
            focus[item.address] = (tuple(ea for ea, _l in item.crypto) + tuple(entry[0] for entry in item.api_hashes), why)
    decoders = [address for address in focus if authored(address)]
    decoders += [item.address for item in overview.functions
                 if authored(item.address) and set(item.signal_kinds) & set(yara_rule.DECODER_SIGNALS)]
    plan = []
    for address in list(dict.fromkeys(decoders))[:DECODER_FUNCTIONS]:
        addresses, why = focus.get(address, ((), "decryption / decoding routine"))
        plan.append((address, "decoder", why, addresses))
    core: List[Tuple[int, str]] = []
    for evidence in sorted(verdict.evidence, key=lambda entry: -entry.weight):
        if evidence.weight > 0:
            core += [(int(match, 16), _label(evidence.category)) for text in evidence.addresses
                     for match in re.findall(r"0x([0-9A-Fa-f]+)", text)]
    core += [(item.address, _label(item.categories[0])) for item in ranked if item.categories]
    taken = {entry[0] for entry in plan}
    count = 0
    for address, why in core:
        if count >= CORE_FUNCTIONS:
            break
        if address not in taken and authored(address):
            taken.add(address)
            plan.append((address, "core", why, ()))
            count += 1
    return plan


_GENERIC_TYPE = re.compile(r"^(<|Microsoft\.|System\.|EmbeddedAttribute|RefSafety|My(\.|$))|"
                           r"^(Program|Form\d+|Class\d+|Resources|Settings|App|Main|Loader|Utils?|Helper)$|AnonymousType|"
                           r"\.Properties\.(Resources|Settings)$")


def dotnet_inputs(data: bytes, assessment: Any, level: str) -> Dict[str, Any]:
    """#US strings (by method), author type / P/Invoke names and IL windows of the methods with findings."""
    from ida_ai_malware_analyst_plugin.analysis import dotnet_meta

    info = dotnet_meta.analyse(data)
    evidence: List[Tuple[str, str]] = []
    for finding in sorted(getattr(assessment, "findings", ()) or (), key=lambda item: -item.weight):
        if finding.weight > 0:
            evidence.append((str(finding.location), finding.description[:60]))
    names = {item["method"] for item in info["per_method"]}
    wanted: List[Tuple[str, str, str]] = []
    for location, why in evidence:
        for method in sorted(names):
            if method and method in location and method not in {item[0] for item in wanted}:
                wanted.append((method, "core", why))
    if info["entry_point"] in names and info["entry_point"] not in {item[0] for item in wanted}:
        wanted.append((info["entry_point"], "core", "entry point"))
    order = {name: number for number, (name, _r, _w) in enumerate(wanted)}
    strings: List[Tuple[str, str, str]] = []
    for item in sorted(info["per_method"], key=lambda entry: order.get(entry["method"], len(order))):
        strings += [(text, item["method"], "") for text in item["strings"]]
    imports = {entry.split("!", 1)[1] for entry in info["pinvoke"] if "!" in entry}
    for name in info["types"]:
        short = name.rsplit(".", 1)[-1]
        if len(short) >= 8 and short.isascii() and not _GENERIC_TYPE.search(name) and short not in imports:
            strings.append((short, "type " + name, ""))
    return {"author_strings": tuple(strings),
            "code_sources": tuple(code_bytes.il_sources(data, wanted[:CORE_FUNCTIONS + DECODER_FUNCTIONS], level))}


def mvid(data: bytes) -> str:
    """Module version id: identifies one .NET build (rule metadata only: it changes on every compile)."""
    import uuid

    from ida_ai_malware_analyst_plugin.analysis import dotnet_meta as dm

    try:
        sections, clr = dm.clr_header(data)
        base = dm._rva_to_off(clr["metadata_rva"], sections)
        blob = data[base:base + clr["metadata_size"]]
        md = dm.parse_metadata(data, base, clr["metadata_size"])
        index = md.rows("Module")[0]["Mvid"]
        at = blob.index(b"#GUID\x00") - 8
        offset = int.from_bytes(blob[at:at + 4], "little") + 16 * (index - 1)
        return str(uuid.UUID(bytes_le=blob[offset:offset + 16]))
    except Exception:
        return ""


def gather(config: Dict[str, Any], triage: Any, sample: Path, name: str, assessment: Any = None) -> yara_rule.YaraInputs:
    """Verdict facts + author strings + instruction bytes; signature facts come from Windows / YARA."""
    from ida_ai_malware_analyst_plugin.analysis.pe_static import signature_trust

    overview, outcome = triage.overview, triage.outcome
    level = level_of(config)
    inputs = dataclasses.replace(_base_inputs(name, outcome, overview), generalisation=level)
    if yara_rule.skip_reason(inputs.classification) is not None:
        return inputs
    data = sample.read_bytes()
    inputs = dataclasses.replace(
        inputs, sha256=hashlib.sha256(data).hexdigest(), md5=hashlib.md5(data).hexdigest(), file_size=len(data),
        header=data[:64], pe_kind=yara_rule.pe_kind_of(data))
    if assessment is not None:
        inputs = dataclasses.replace(inputs, **dotnet_inputs(data, assessment, level))
    else:
        ranges = code_bytes.image_ranges(triage.db)
        sources, seen = [], set()  # type: List[Any], Set[int]
        for address, role, why, focus in native_plan(overview, outcome.verdict, triage.ranked):
            source = code_bytes.native_source(triage.db, address, role, why, focus, level, ranges)
            if source is not None and source.address not in seen:
                seen.add(source.address)
                sources.append(source)
        tables = tuple((table.algorithm, tuple(table.entries)) for table in
                       getattr(getattr(overview, "code_signals", None), "hash_tables", ()) or ())
        inputs = dataclasses.replace(inputs, code_sources=tuple(sources), hash_tables=tables,
                                     author_strings=yara_rule.author_strings_from_functions(overview.functions))
    from ida_ai_malware_analyst_plugin.plugin import PluginController as _Plugin  # packed fallback only

    inputs = _Plugin._packed_yara_inputs(inputs, data)
    try:
        status, detail = signature_trust(str(sample), check_revocation=False)   # no network: no CRL / OCSP
    except Exception:
        status, detail = "", ""
    pinned = (yara_tool.verified_thumbprints(executable(config), str(sample))
              if status in ("revoked", "untrusted", "invalid") else ())
    return dataclasses.replace(inputs, signature_status=status, signature_detail=detail, pinned_thumbprints=pinned)


def _gates(yara: Optional[Path], sample: Path, folders: Tuple[str, ...] = ()):
    """``folders``: quick clean check of a draft (config ``yara.draft_clean_dirs``; default System32 + SysWOW64)."""
    def verify(text: str, name: str) -> Optional[bool]:
        status = yara_tool.verify_rule(yara, text, name, str(sample)).status
        return True if status == "verified" else (None if status == "not_verified" else False)

    return verify, lambda text, name: yara_tool.scan_clean(yara, text, name, folders)


def _finish(config: Dict[str, Any], result: Any, inputs: Any, data: bytes, sample: Path) -> Tuple[Any, Any]:
    yara = executable(config)
    run = yara_tool.verify_rule(yara, result.text, result.rule_name, str(sample))
    if run.status == "verified":
        verify, clean = _gates(yara, sample, tuple(config.get("yara", {}).get("draft_clean_dirs", ())))
        result, inputs = yara_harden.harden(result, inputs, data, verify, clean)
        if not result.has_rule:
            return result, inputs
        run = yara_tool.verify_rule(yara, result.text, result.rule_name, str(sample))
    return dataclasses.replace(result, status=run.status, verification=run.detail, yara_path=run.executable), inputs


def _brand(result: Any) -> Any:
    return dataclasses.replace(result, text=result.text.replace("IDA AI Malware Analyst (auto-generated draft)", AUTHOR, 1))


def generate(config: Dict[str, Any], inputs: Any, sample: Path) -> Tuple[Any, Any]:
    if yara_rule.skip_reason(inputs.classification) is not None:
        return yara_rule.build_rule(inputs, None), inputs
    if sample.stat().st_size > MAX_SAMPLE_BYTES:
        return yara_rule.YaraRuleResult(status=yara_rule.STATUS_SKIPPED, verification="sample too large"), inputs
    data = sample.read_bytes()
    result = yara_rule.build_rule(inputs, data)
    if not result.has_rule:
        return result, inputs
    result, inputs = _finish(config, result, inputs, data, sample)
    return _brand(result), inputs


def refine_payload(result: Any, inputs: Any, sample: Path) -> Dict[str, Any]:
    return yara_harden.refine_payload(result, inputs, sample.read_bytes())


def refine(config: Dict[str, Any], result: Any, inputs: Any, sample: Path, reply: str) -> Tuple[Any, Any, str]:
    """Apply one AI proposal (JSON text) under the plugin's limits. Returns (rule, inputs, outcome text);
    the previous rule is returned unchanged when the proposal is unusable or makes the rule weaker."""
    try:
        plan = yara_harden.parse_refine(reply)
    except ValueError as exc:
        return result, inputs, "not applied: {0}".format(exc)
    data = sample.read_bytes()
    candidate, new_inputs, applied = yara_harden.apply_refinement(result, inputs, data, plan)
    if not candidate.has_rule or not yara_harden.item_count(candidate):
        return result, inputs, "not applied: the proposal left no strings or patterns"
    refined, new_inputs = _finish(config, candidate, new_inputs, data, sample)
    if not refined.has_rule or refined.status != "verified":
        return result, inputs, "not applied: {0}".format(refined.verification)
    fewer = yara_harden.item_count(refined) < yara_harden.item_count(result)
    if len(refined.weaknesses) > len(result.weaknesses) or (fewer and refined.weaknesses):
        return result, inputs, "not applied: weaker rule ({0})".format("; ".join(refined.weaknesses))
    quality = tuple("AI refinement: " + item for item in [plan["reason"] or "no reason given"] + applied)
    return _brand(dataclasses.replace(refined, refined_by_ai=True, quality=quality + tuple(refined.quality))), new_inputs, "applied"


def write_case(case: Path, result: Any, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    folder = case / "yara"
    folder.mkdir(exist_ok=True)
    for old in folder.glob("*.yar"):
        old.unlink()   # generated drafts only: this folder is written by nobody else
    summary = {
        "rule": result.rule_name, "status": result.status, "verification": result.verification,
        "strings": len(result.strings), "patterns": len(result.patterns), "quality": list(result.quality),
        "weaknesses": list(result.weaknesses), "notes": list(result.notes), "refined_by_ai": result.refined_by_ai,
        "needs_refinement": bool(result.weaknesses), "file": ""}
    summary.update(extra or {})
    if result.has_rule and result.status == "verified":
        path = folder / (result.rule_name + ".yar")
        path.write_text(result.text, encoding="utf-8")
        summary["file"] = path.name
    elif result.has_rule:
        summary["rejected_text"] = result.text
    (folder / "yara.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary