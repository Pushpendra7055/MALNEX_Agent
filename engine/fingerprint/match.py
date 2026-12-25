"""Pipeline entry point: fingerprint a triaged sample and compare it with the family database."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engine.fingerprint import features, store
from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding


def collect(triage: Any, sample: Optional[Path] = None) -> Tuple[str, List[features.Fingerprint]]:
    """(kind, fingerprints). ``sample`` is only needed when ``triage.db`` is missing (IL-only overview)."""
    from engine.dotnet import route

    db = getattr(triage, "db", None)
    path = Path(sample) if sample is not None else db.sample_path
    data = path.read_bytes()
    if route.is_dotnet(data):
        return "dotnet", features.dotnet(data)
    if db is None:
        return "native", []
    return "native", features.native(db, triage.overview, triage.ranked)


def match(config: Dict[str, Any], triage: Any, sample: Optional[Path] = None, exclude: Tuple[str, ...] = ()) -> Dict[str, Any]:
    """``{"matches", "file_matches", "findings", "functions", "kind"}``. ``findings`` are vendored
    ``StaticFinding`` objects for ``compute_verdict(static=...)``. Raises nothing the caller must handle
    beyond ordinary I/O errors."""
    from engine.intake.hashing import file_hashes

    settings = config.get("fingerprint", {}) if isinstance(config.get("fingerprint", {}), dict) else {}
    empty = {"kind": "", "functions": 0, "matches": [], "file_matches": [], "findings": []}
    if settings.get("enabled", True) is False:
        return empty
    database = store.FeatureStore(settings.get("database") or None)
    if not any(item["family"] != store.BACKGROUND for item in database.samples()):
        return empty
    path = Path(sample) if sample is not None else triage.db.sample_path
    kind, functions = collect(triage, path)
    matches = [item for item in database.match(functions, kind, exclude)
               if item["matched"] >= store.MIN_MATCHED and max(item["similarity"], item["reference_share"]) >= store.REPORT_SHARE]
    files = database.file_matches(file_hashes(path), exclude)
    findings: List[StaticFinding] = []
    named = set()
    for item in files:
        if item["family"] not in named and ("same file" in item["reasons"] or "same PE body, different overlay" in item["reasons"]):
            named.add(item["family"])
            findings.append(StaticFinding("family_code", "{0}: {1} as known sample {2}".format(
                item["family"], item["reasons"][0], item["sample"][:12]), 30, "whole file"))
    for item in matches:
        if item["family"] in named:
            continue
        named.add(item["family"])
        share = max(item["similarity"], item["reference_share"])
        strong = item["matched"] >= store.STRONG_MATCHED and share >= store.STRONG_SHARE
        findings.append(StaticFinding(
            "family_code", "{0} of {1} author functions match family {2} ({3}, {4:.0%} of this file's and {5:.0%} of the known "
            "sample's author code)".format(item["matched"], item["author_functions"], item["family"], item["tier"],
                                           item["similarity"], item["reference_share"]),
            30 if strong else 10, item["matched_functions"][0]["address"]))
    return {"kind": kind, "functions": len(functions), "matches": matches, "file_matches": files, "findings": findings}
