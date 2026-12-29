"""L2 + L3: overview through the Ghidra-backed IDA shim, then the vendored local verdict.

Mirrors the IDA plugin's ``_collect_binary`` and ``_build_triage``. No AI.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

from engine.ghidra import ida_shim, runner
from ida_ai_malware_analyst_plugin.analysis import rule_pack
from ida_ai_malware_analyst_plugin.analysis.code_origin import ANALYSABLE_ORIGINS
from ida_ai_malware_analyst_plugin.analysis.binary_triage import BinaryTriageOutcome, format_binary_triage
from ida_ai_malware_analyst_plugin.analysis.callflow import analysis_path, suspicious_call_flows
from ida_ai_malware_analyst_plugin.analysis.packing import assess_packing
from ida_ai_malware_analyst_plugin.analysis.pe_static import dllmain_patches_host, parse_pe_file, static_findings
from ida_ai_malware_analyst_plugin.analysis.triage import build_triage_report, rank_functions
from ida_ai_malware_analyst_plugin.analysis.verdict import compute_verdict

SWEEP_CANDIDATE_TOP_N = 40   # same pool the plugin's verdict sees
TRIAGE_TOP_N = 15
ENTROPY_SAMPLE_BYTES = 1 << 20


@dataclasses.dataclass
class LocalTriage:
    overview: Any
    stats: Any
    outcome: BinaryTriageOutcome
    text: str
    db: Any = None
    ranked: Any = ()
    fingerprints: Dict[str, Any] = dataclasses.field(default_factory=dict)


def run(raw_path: Path, sample: Path, rules: rule_pack.RulePackScan, unpack: Any = None,
        config: Any = None) -> LocalTriage:
    """``unpack``: the L1b ``local_unpack.LocalUnpack`` (layer findings + rule hits inside layers), optional.
    ``config``: pipeline configuration; without it no fingerprint lookup is made."""
    db = ida_shim.GhidraDb(raw_path, sample)
    modules, triage_modules = ida_shim.install(db)

    from ida_ai_malware_analyst_plugin.ida.binary_stats import collect_binary_stats
    from ida_ai_malware_analyst_plugin.ida.triage_data import collect_binary_overview

    overview = collect_binary_overview(modules, triage_modules=triage_modules)
    if overview is None:
        raise RuntimeError("the IDA shim reported no program")
    stats = collect_binary_stats(overview, modules, sample_bytes=ENTROPY_SAMPLE_BYTES)

    if rules.hits:
        rules = rule_pack.with_functions(rules, lambda offset: ida_shim.function_at_file_offset(db, offset))

    ranked = rank_functions(overview, top_n=SWEEP_CANDIDATE_TOP_N)
    report = build_triage_report(overview, top_n=TRIAGE_TOP_N)
    pe = parse_pe_file(str(sample))
    try:
        findings = tuple(static_findings(pe, dllmain_patches_host(overview)))
    except Exception:  # malformed input never breaks triage
        findings = ()
    layer_findings = tuple(getattr(unpack, "findings", ()) or ())
    layer_hits = tuple(getattr(unpack, "rule_hits", ()) or ())
    fingerprints: Dict[str, Any] = {"matches": [], "file_matches": [], "findings": []}
    if config is not None and config.get("fingerprint", {}).get("enabled", True):
        from engine.fingerprint import match

        pure_il = Path(raw_path).name == runner.DOTNET_RAW
        try:
            fingerprints = match.match(config, SimpleNamespace(db=None if pure_il else db, overview=overview, ranked=ranked), sample)
        except Exception as exc:  # a missing or damaged database never blocks the verdict
            fingerprints["error"] = str(exc)[:200]
    layer_findings += tuple(fingerprints.get("findings") or ())
    verdict = compute_verdict(overview, stats, ranked, pe=pe, static=findings + layer_findings,
                              rule_hits=tuple(rules.hits) + layer_hits)
    notes = tuple(note for note in (rules.note, getattr(unpack, "note", "")) if note) + tuple(getattr(unpack, "lines", ()) or ())
    if notes:
        verdict = dataclasses.replace(verdict, notes=tuple(verdict.notes) + notes)
    sections = tuple(getattr(stats, "sections", ()) or ())
    overlay = pe.overlay_size if pe is not None and getattr(pe, "is_pe", False) else getattr(stats, "overlay_size", None)
    packing = assess_packing(
        overview,
        section_entropies={item.name: item.entropy for item in sections},
        section_raw_sizes={item.name: item.raw_size_hint for item in sections if item.raw_size_hint is not None},
        overlay_size=overlay,
    )
    flows = suspicious_call_flows(overview, ranked)
    path = analysis_path(overview, ranked, flows)
    outcome = BinaryTriageOutcome(report, verdict, packing, flows, path, pe, findings,
                                  int(getattr(overview, "recovered_literal_count", 0) or 0),
                                  getattr(overview, "code_signals", None), rule_scan=rules)
    return LocalTriage(overview, stats, outcome, format_binary_triage(outcome), db, tuple(ranked), fingerprints)


def summary(triage: LocalTriage) -> Dict[str, Any]:
    """Compact, JSON-safe overview for overview.json (no assembly)."""
    overview = triage.overview
    names = {item.address: item.name for item in overview.functions}
    functions = [
        {"address": item.address, "name": item.name, "size": item.size, "instructions": item.instruction_count,
         "origin": item.origin, "package": item.package, "xrefs_to": item.xrefs_to,
         "imports_called": list(item.imports_called), "strings": list(item.referenced_strings[:8]),
         "signals": list(item.signal_kinds), "thunk": item.is_thunk, "library": item.is_library,
         **({"linked_imports": list(item.linked_imports)} if getattr(item, "linked_imports", ()) else {}),
         # library functions the author code calls, by their recovered names
         **({"calls": [names.get(callee, "sub_{0:X}".format(callee)) for callee in item.callees[:24]]}
            if item.callees and item.origin in ANALYSABLE_ORIGINS and not item.is_thunk else {})}
        for item in overview.functions
    ]
    origin = overview.origin_index
    return {
        "architecture": overview.architecture, "bitness": overview.bitness, "file_type": overview.file_type,
        "language": overview.language,
        "origin_counts": dict(getattr(origin, "counts", {}) or {}) if origin is not None else {},
        "entry_points": [dataclasses.asdict(item) for item in overview.entry_points],
        "segments": [dataclasses.asdict(item) for item in overview.segments],
        "imports": [dataclasses.asdict(item) for item in overview.imports],
        "string_count": len(overview.strings),
        "truncated": list(overview.truncated_sections), "unavailable": list(overview.unavailable_sections),
        "sections": [dataclasses.asdict(item) for item in getattr(triage.stats, "sections", ())],
        "functions": functions,
    }
