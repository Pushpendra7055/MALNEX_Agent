"""Build / refine the rule of an existing case. Uses the cached Ghidra export and the recorded verdict."""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any, Dict, Tuple

from engine import ROOT
from engine.yara import builder


def find_case(text: str) -> Path:
    if not re.fullmatch(r"[0-9a-fA-F]{6,64}", text):
        raise SystemExit("give a case SHA-256 (or a prefix of at least 6 digits)")
    found = [item for item in (ROOT / "cases").glob(text.lower() + "*") if (item / "sample.bin").is_file()]
    if len(found) != 1:
        raise SystemExit("{0} cases match {1}".format(len(found), text))
    return found[0]


def _inputs(config: Dict[str, Any], case: Path) -> Any:
    """Inputs from the case's own files: the cached Ghidra export and the recorded verdict (no new peel)."""
    from engine.analysis import local_triage
    from engine.dotnet import route
    from engine.ghidra import runner
    from ida_ai_malware_analyst_plugin.analysis import dotnet_assess, rule_pack

    sample = case / "sample.bin"
    data = sample.read_bytes()
    try:
        recorded = json.loads((case / "verdict.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SystemExit("no verdict.json in {0}: run run_triage.py first".format(case))
    assessment = dotnet_assess.assess_bytes(data) if route.is_dotnet(data) else None
    triage = local_triage.run(runner.cached(case) or runner.export(config, sample, case), sample, rule_pack.RulePackScan((), "", ()))
    verdict = dataclasses.replace(triage.outcome.verdict, **{
        key: recorded[key] for key in ("classification", "subtype", "confidence") if key in recorded})
    triage.outcome = dataclasses.replace(triage.outcome, verdict=verdict)
    return builder.gather(config, triage, sample, case.name[:12], assessment)

def _generate(config: Dict[str, Any], case: Path) -> Tuple[Any, Any]:
    return builder.generate(config, _inputs(config, case), case / "sample.bin")


def build_case(config: Dict[str, Any], case: Path) -> Dict[str, Any]:
    result, _inputs_used = _generate(config, case)
    return builder.write_case(case, result)


def payload(config: Dict[str, Any], case: Path) -> Dict[str, Any]:
    result, inputs = _generate(config, case)
    if not result.has_rule:
        raise SystemExit("no rule to refine: " + result.verification)
    return builder.refine_payload(result, inputs, case / "sample.bin")


def refine_case(config: Dict[str, Any], case: Path, reply: str) -> Dict[str, Any]:
    result, inputs = _generate(config, case)
    if not result.has_rule:
        raise SystemExit("no rule to refine: " + result.verification)
    refined, _used, outcome = builder.refine(config, result, inputs, case / "sample.bin", reply)
    return builder.write_case(case, refined, {"refinement": outcome})