"""L4 investigation of a whole case chain: unpack first (the AI chooses how; the analyst approves), then every stage.

``ai_tool.py investigate`` (the UI's "Investigate with AI") runs this:

1. A packed sample that waits for its unpack (route ``packed-pending``): the AI picks the unpacker (``unpack_plan``).
   Emulated / mal_unpack: an approval request (UI toast); the UI's Approve runs the unpack, then this investigation again.
   Recipe: the stub is analysed in full (Ghidra) and the recipe turn writes a static decode recipe that the engine runs.
2. The sample itself (unless it is only the wrapper of an unpacked child), then each child case of its chain: the
   unpacked program first, then what it drops or decrypts. Each gets its own AI turns (it may only raise its verdict).
3. A child the AI raised, or a recipe layer, re-triages the parent so the chain's verdict reaches it, then the
   report. A recipe that worked is saved as pending local knowledge; the analyst approves it with a toast.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List

MAX_CHILDREN = 8


def _read(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _triage(case: Path, extra: List[str], step: Callable[[str], None]) -> int:
    from engine import ROOT

    step("re-triage {0} {1}".format(case.name[:12], " ".join(extra)).strip())
    done = subprocess.run([sys.executable, "-I", str(ROOT / "run_triage.py"), str(case / "sample.bin"), "--fresh"] + extra,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    return done.returncode


def _activate(entry_id: str, step: Callable[[str], None]) -> bool:
    from engine import ROOT

    done = subprocess.run([sys.executable, "-I", str(ROOT / "knowledge_tool.py"), "activate", entry_id],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace")
    step("learned recipe {0}: {1}".format(entry_id, "active" if done.returncode == 0 else "not activated"))
    return done.returncode == 0


def stages(case: Path) -> List[Path]:
    """The child cases below ``case`` (unpacked program first, depth first), at most MAX_CHILDREN."""
    out: List[Path] = []
    seen = {case.name}

    def walk(node: Path) -> None:
        children = _read(node / "verdict.json").get("children") or []
        children = sorted((item for item in children if isinstance(item, dict)), key=lambda item: item.get("how") != "unpacked")
        for item in children:
            sha = str(item.get("sha256") or "")
            child = case.parent / sha
            if not sha or sha in seen or not (child / "verdict.json").is_file() or len(out) >= MAX_CHILDREN:
                continue
            seen.add(sha)
            out.append(child)
            walk(child)

    walk(case)
    return out


def run(config: Dict[str, Any], case: Path, provider_override: str = "", analyst_request: bool = True,
        step: Callable[[str], None] = lambda _text: None) -> Dict[str, Any]:
    from engine.ai import session, unpack_plan

    result: Dict[str, Any] = {"case": case.name, "stages": []}
    if _read(case / "facts.json").get("route") == "packed-pending":
        provider = session.build_provider(config, provider_override)
        plan = unpack_plan.choose(config, case, provider, step)
        result["plan"] = plan
        step("unpack plan: {0} ({1}: {2})".format(plan.get("method") or "none", plan.get("by"), plan.get("reason")))
        if not plan.get("method"):
            result["stopped"] = "no unpack method is left for this sample"
            return result
        unpack_plan.record(case, plan)
        if plan["method"] in unpack_plan.KIND_OF:
            packer = str((_read(case / "verdict.json").get("static_unpack") or {}).get("packer") or "")
            asked = unpack_plan.ask(case, unpack_plan.KIND_OF[plan["method"]], plan.get("reason") or "", provider_override,
                                    packer=packer, by=plan.get("by"), then="ai")
            step("waiting for the analyst: approve the {0} unpack (toast in the UI, or this case's Summary)".format(
                "emulated" if plan["method"] == "emulated" else "mal_unpack"))
            result.update(awaiting_approval=asked, stopped="waiting for the analyst's approval")
            return result
        # a static recipe: the stub's code is needed, so it is analysed in full once
        _triage(case, ["--analyse-stub"], step)
    targets = ([] if _read(case / "facts.json").get("route") == "packed-wrapper" else [case]) + stages(case)
    changed = False
    for target in targets:
        step("investigating {0}".format(target.name[:12] if target != case else "the sample"))
        try:
            done = session.investigate(config, target, analyst_request=analyst_request or target != case,
                                       provider_override=provider_override)
        except (ValueError, FileNotFoundError) as exc:
            done = {"ran": False, "why": "{0}: {1}".format(type(exc).__name__, str(exc)[:200])}
        recipe = done.get("recipe") or {}
        for item in recipe.get("recipes") or []:
            learned = item.get("learned") or {}
            if learned.get("verified"):
                # verified (fires on its case, on no CLEAN case): active at once, so the next sample of this packer /
                # crypter is decrypted by the local engine with no AI and no approval (knowledge_tool.py retire takes it out)
                auto = (config.get("knowledge") or {}).get("auto_activate", True) is not False
                if auto and _activate(str(learned.get("id")), step):
                    learned["active"] = True      # shown on the AI tab and in the report; knowledge_tool.py retire undoes it
                else:
                    unpack_plan.ask(case, "activate", "the AI's recipe {0} decrypted a payload of {1} and passed verification "
                                    "(fires on its case, on no CLEAN case): activate it so the local engine runs it on every "
                                    "new sample".format(item.get("name"), target.name[:12]), provider_override,
                                    target=learned.get("id"))
        if recipe.get("saved"):
            _triage(target, [], step)    # the recipe layer becomes a child case of this stage
            changed = True
        changed = changed or (bool(done.get("raised") or done.get("cleared")) and target != case)
        result["stages"].append({"case": target.name, "ran": done.get("ran"), "raised": done.get("raised"),
                                 "stopped": done.get("stopped") or done.get("why"), "recipes": len(recipe.get("saved") or [])})
    if changed:
        _triage(case, [], step)          # the raised / new children reach the parent's verdict (children are reused)
    try:
        from engine.report import writer

        step("writing the report")
        writer.write(case)
    except Exception as exc:   # the report never hides the investigation's result
        result["report_error"] = str(exc)[:200]
    result["final"] = _read(case / "verdict.json").get("final") or _read(case / "verdict.json").get("classification")
    result["stopped"] = "chain investigated"
    return result
