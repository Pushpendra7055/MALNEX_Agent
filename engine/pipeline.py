"""malnex pipeline: L0 intake, L1 signatures, L1b layer peel, family packs, L2 Ghidra / IL overview, L3 local verdict,
child cases, draft YARA rule, final verdict, report. The AI (L4) runs only when ``ai.enabled`` is true and a trigger holds.

Writes cases\\<sha256>\\{sample.bin, facts.json, overview.json, verdict.json, triage.md, layers.json, layers\\}.
The sample is only read; nothing from it is executed.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import re
import shutil
import stat
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from engine import ROOT, __version__
from engine.config import load_config
from engine.ghidra import runner
from engine.intake import pe_extras
from engine.intake.hashing import file_hashes
from engine.signatures import yara_scan
from ida_ai_malware_analyst_plugin.analysis.binary_triage import verdict_to_dict


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {field.name: _jsonable(getattr(value, field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Path):
        return str(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _write(path: Path, data: Any) -> None:
    path.write_text(json.dumps(_jsonable(data), indent=2, ensure_ascii=False), encoding="utf-8")


def prepare_case(sample: Path, cases_dir: Optional[Path] = None) -> Path:
    """Copy the sample into cases\\<sha256>\\sample.bin (read-only); the original is never touched."""
    digest = file_hashes(sample)["sha256"]
    case = (cases_dir or ROOT / "cases") / digest
    case.mkdir(parents=True, exist_ok=True)
    copy = case / "sample.bin"
    if not copy.is_file():
        shutil.copyfile(sample, copy)
        copy.chmod(stat.S_IREAD)
    return case


def _original(sample: Path, case: Path) -> str:
    """Where the sample came from; a re-run on the case's own copy keeps the recorded origin."""
    if Path(sample).resolve() == (case / "sample.bin").resolve():
        try:
            return str(json.loads((case / "facts.json").read_text(encoding="utf-8"))["original_path"])
        except (OSError, ValueError, KeyError):
            pass
    return str(sample)


def _build_rule(config: Dict[str, Any], triage: Any, copy: Path, case: Path, dotnet_step: Any, unpack: Any,
                verdict: Dict[str, Any]) -> Dict[str, Any]:
    """Draft YARA rule for a MALWARE verdict that no family-pack rule covers yet. Never blocks the pipeline."""
    from engine.yara import builder

    if verdict["classification"] != "MALWARE":
        # a draft from an earlier run that called the file MALWARE no longer applies: remove it
        stale = [item for item in (case / "yara").glob("*") if item.is_file() and item.suffix in (".yar", ".json")] \
            if (case / "yara").is_dir() else []
        for item in stale:
            item.unlink(missing_ok=True)
        note = " (removed the earlier draft: {0})".format(", ".join(item.name for item in stale if item.suffix == ".yar")) \
            if stale else ""
        return {"status": "skipped", "verification": "verdict is not MALWARE" + note}
    if not config.get("yara", {}).get("auto_build", True):
        return {"status": "skipped", "verification": "yara.auto_build is off"}
    # covered only when an analyst rule matches the file itself: a rule that matches a decoded layer (an encrypted or
    # compressed payload) never fires on the file as it lies on disk, so the outer file still gets its own rule
    own = [hit for hit in triage.outcome.rule_scan.hits if hit.user]
    if own:
        return {"status": "covered", "rule": own[0].rule, "verification": "already covered by {0} in {1}: no new rule written".format(
            own[0].rule, own[0].source or "the analyst's rules")}
    inner = sorted({hit.rule for hit in unpack.rule_hits if hit.user})
    try:
        local = dataclasses.replace(triage.outcome.verdict, **{
            key: verdict[key] for key in ("classification", "subtype", "confidence")})
        triage.outcome = dataclasses.replace(triage.outcome, verdict=local)
        inputs = builder.gather(config, triage, copy, case.name[:12], dotnet_step.assessment if dotnet_step else None)
        result, _used = builder.generate(config, inputs, copy)
        summary = builder.write_case(case, result)
    except Exception as exc:
        return {"status": "error", "verification": "{0}: {1}".format(type(exc).__name__, str(exc)[:200])}
    if inner:   # the outer layer's rule; the payload has its own
        summary["payload_rules"] = inner
        summary["verification"] = "{0} (outer file; its decoded payload matches {1})".format(
            summary.get("verification", ""), ", ".join(inner[:3])).strip()
    return _save_rule(config, case, summary)


def _save_rule(config: Dict[str, Any], case: Path, summary: Dict[str, Any]) -> Dict[str, Any]:
    """Append a verified draft with no weakness to rules\\user_rules.yar (``yara.auto_save``, on by default), so the next
    sample of the same family is caught by a rule. Same checks as ``ai_tool.py yara-save``: new name, compiles, matches
    the sample, no hit in the clean corpus, the whole file still compiles. Never blocks the pipeline."""
    if not config.get("yara", {}).get("auto_save", True) or summary.get("status") != "verified" or \
            summary.get("needs_refinement") or not summary.get("file"):
        return summary
    from engine.yara import user_rules

    try:
        path = case / "yara" / summary["file"]
        text = user_rules._set_meta(path.read_text(encoding="utf-8"), "note",
                                    "Built by the local engine from a MALWARE verdict; verified by malnex (sample match, "
                                    "clean corpus)", overwrite=False)
        saved, checks, message = user_rules.append(config, text, case)
    except Exception as exc:
        saved, checks, message = False, [], "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
    summary.update(saved_to_user_rules=saved, save_message=message, save_checks=checks)
    try:
        (case / "yara" / "yara.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return summary


def _family(config: Dict[str, Any], copy: Path, case: Path, hashes: Dict[str, Any], rules: Any, layers: Dict[str, Any],
            fingerprints: Sequence[Any] = ()) -> Dict[str, Any]:
    empty = {"family": "", "kind": "", "confidence": "", "notes": [], "config": {}, "payloads": []}
    if not config.get("families", {}).get("enabled", True):
        return empty
    from engine.families import router

    try:
        return router.run(config, copy, case, hashes, rules.hits, layers, fingerprint_matches=fingerprints)
    except Exception as exc:  # a pack never blocks the rest of the pipeline
        return dict(empty, notes=["family router failed: {0}".format(str(exc)[:200])])


def _apply_family(verdict: Dict[str, Any], family: Dict[str, Any]) -> Dict[str, Any]:
    """Record the pack result. A family whose static extractor succeeded may raise the verdict, never lower it."""
    from engine.families import router

    verdict["family_pack"] = family
    if not family.get("family"):
        return verdict
    verdict["family_config"] = family.get("config") or {}
    verdict["final_payloads"] = list(verdict.get("final_payloads") or []) + [
        dict(item, layer="family") for item in family.get("payloads") or []]
    known = {(item.get("kind"), item.get("value")) for item in verdict.get("hidden_indicators") or []}
    verdict["hidden_indicators"] = list(verdict.get("hidden_indicators") or []) + [
        {"kind": item["type"], "value": item["value"], "layer": "family config"} for item in router.indicators(family)
        if (item["type"], item["value"]) not in known]
    if family.get("confidence") != "confirmed" or family.get("kind") != "family" or verdict["classification"] == "MALWARE":
        return verdict
    before = "{0} {1}%".format(verdict["classification"], verdict["confidence"])
    subtype = "Known malware family - {0}".format(family["family"])
    verdict.update({
        "classification": "MALWARE", "subtype": subtype, "confidence": max(85, int(verdict["confidence"] or 0)),
        "score": max(80, int(verdict["score"] or 0)), "band": "malicious", "band_label": "Malicious",
        "evidence": ["[+40] family pack {0}: its static extractor recovered the configuration".format(family["family"])]
        + list(verdict.get("evidence") or []),
        "notes": list(verdict.get("notes") or []) + ["raised from {0} by the family pack".format(before)]})
    verdict["headline"] = "VERDICT: Malicious ({0}/100) | MALWARE / {1} - confidence {2}%".format(
        verdict["score"], subtype, verdict["confidence"])
    return verdict


_BUILD: List[str] = []


#: engine folders whose code cannot change a verdict (front end, installer): editing them keeps cached children valid
_BUILD_SKIP = ("ui", "install")


def engine_build() -> str:
    """Fingerprint of the code that produces a verdict (the content of every .py under engine\\, without the UI and the
    installer): a cached child verdict is reused only when that code is the same, not just the version string. Content,
    not file times, so a copy, a checkout or an unrelated edit does not make every child case run again."""
    if not _BUILD:
        import hashlib

        digest = hashlib.sha256()
        base = ROOT / "engine"
        for item in sorted(base.rglob("*.py")):
            relative = item.relative_to(base)
            if "__pycache__" in item.parts or relative.parts[0] in _BUILD_SKIP:
                continue
            try:
                data = item.read_bytes().replace(b"\r\n", b"\n")
            except OSError:
                continue
            digest.update(relative.as_posix().encode("utf-8") + b"\0" + hashlib.sha256(data).digest())
        _BUILD.append(digest.hexdigest()[:16])
    return _BUILD[0]


_INPUT_HASHES: Dict[Tuple[str, int, int], bytes] = {}   # (path, size, mtime) -> content hash, per process


def analysis_inputs(config: Dict[str, Any]) -> str:
    """Fingerprint of everything outside the sample that can change a verdict: the engine code (``engine_build``), the
    content of every rule file the scan uses (Malpedia, YARA-Forge, Yara_Repo, user_rules.yar, family packs) with the
    disabled.txt / features.json next to them, and the learned rules and recipes in knowledge\\. A case whose
    verdict carries the same fingerprint is shown again as it is instead of being analysed again."""
    import hashlib

    digest = hashlib.sha256(engine_build().encode("ascii"))
    emulation = config.get("emulation") if isinstance(config.get("emulation"), dict) else {}
    if emulation.get("enabled") is True and emulation.get("auto_unpack") is True:   # packed files come out differently
        digest.update(b"emulated-unpack\0")
    files = list(yara_scan.rule_files(config))
    for folder in sorted({item.parent for item in files}):
        files += [folder / "disabled.txt", folder / "features.json"]
    knowledge = ROOT / "knowledge"
    if knowledge.is_dir():
        files += sorted(item for item in knowledge.rglob("*") if item.is_file() and item.suffix.lower() in (".json", ".yar", ".yara", ".txt"))
    for item in sorted(set(files)):
        try:
            info = item.stat()
            key = (str(item).lower(), info.st_size, info.st_mtime_ns)
            if key not in _INPUT_HASHES:
                _INPUT_HASHES[key] = hashlib.sha256(item.read_bytes()).digest()
        except OSError:
            continue
        digest.update(key[0].encode("utf-8", "replace") + b"\0" + _INPUT_HASHES[key])
    return digest.hexdigest()[:16]


def _reusable(case: Path, inputs: str) -> Optional[Dict[str, Any]]:
    """The recorded verdict of ``case`` when it was made by this engine with these inputs (else None)."""
    try:
        recorded = json.loads((case / "verdict.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (recorded.get("engine") == __version__ and recorded.get("engine_build") == engine_build()
            and recorded.get("inputs") == inputs and (case / "triage.md").is_file() and (case / "facts.json").is_file()):
        return recorded
    return None


def _child(path: Path, name: str, cases_dir: Optional[Path], rescan: bool, chain: Tuple[str, ...]) -> Dict[str, Any]:
    """Pipeline result of one contained file; a case already triaged by this engine version is reused."""
    digest = file_hashes(path)["sha256"]
    case = (cases_dir or ROOT / "cases") / digest
    if digest in chain:
        return {"verdict": {}, "case": str(case), "error": "contains itself"}
    if not rescan:
        recorded = _reusable(case, analysis_inputs(load_config()))
        if recorded is not None:
            return {"verdict": recorded, "case": str(case), "reused": True}
    try:
        return run(path, cases_dir, rescan, chain=chain, name=name)
    except Exception as exc:
        return {"verdict": {}, "case": str(case), "error": "{0}: {1}".format(type(exc).__name__, str(exc)[:200])}


#: ai.enabled only allows the AI; a triage calls it only when asked (run_triage.py --ai, the UI's "AI investigation
#: after triage", or ai.auto_after_triage = true in config)
AI_AFTER_TRIAGE = False
#: SHA-256 of the samples the analyst confirmed for an emulated unpack in this run (run_triage.py --emulate-unpack)
EMULATE_CONFIRMED: set = set()
#: SHA-256 of packed samples whose stub is analysed in full this run (run_triage.py --analyse-stub: an AI recipe needs it)
ANALYSE_STUB: set = set()

_AI_FIELDS = ("ai_findings", "model_rationale", "model_evidence")
_RAISED_FIELDS = ("classification", "subtype", "confidence", "score", "band", "band_label", "family_hints", "headline",
                  "decided_by", "ai_raised")


def _unpacked_image(case: Path, unpacked: Dict[str, Any]) -> Optional[Path]:
    """The file of a whole-file static unpack of this case (this run's or an earlier run's), or None."""
    from engine.unpack import static_unpack

    if not unpacked or not str(unpacked.get("status") or "").startswith("unpacked"):
        return None
    method = "emulated" if unpacked.get("method") == "emulated" else "upx"
    entry = unpacked.get("unpacked") or next((item for item in reversed(static_unpack.load_index(case))
                                              if item.get("method") == method), None)
    path = Path(entry.get("path") or Path(case) / static_unpack.FOLDER / str(entry.get("file") or "")) if entry else None
    return path if path is not None and path.is_file() else None


def _learned_unpack(case: Path, copy: Path, cases_dir: Optional[Path], rescan: bool, chain: Tuple[str, ...],
                    timings: Dict[str, Any]) -> Optional[Tuple[Dict[str, Any], List[Dict[str, Any]]]]:
    """(unpacked info, [child record]) when an active learned recipe decrypts a PE out of this packed file, else None."""
    from engine.unpack import children
    from ida_ai_malware_analyst_plugin.analysis import layers as peeler

    try:
        from engine.knowledge import recipes as learned_lib

        outputs, done = learned_lib.apply(case, copy.read_bytes())
    except Exception as exc:  # never blocks the verdict
        timings["learned_recipes_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
        return None
    failed: List[Dict[str, str]] = []
    for path, via in outputs:
        if peeler.pe_header(path.read_bytes()[:1 << 16]) is None or not children.depth_of(chain + (case.name,))[1]:
            failed.append({"id": next((item.get("id") for item in done if path.name.startswith(str(item.get("id")))), "?"),
                           "reason": "its output is not a PE program"})
            continue
        progress("a learned recipe decrypted it: now analysing the decrypted program", chain)
        result = _child(path, path.name, cases_dir, rescan, chain + (case.name,))
        verdict = result.get("verdict") or {}
        if result.get("error") or not verdict.get("classification"):
            failed.append({"id": next((item.get("id") for item in done if path.name.startswith(str(item.get("id")))), "?"),
                           "reason": "the decrypted program could not be analysed: " + str(result.get("error") or "no verdict")[:120]})
            continue
        record = {"sha256": file_hashes(path)["sha256"], "how": "unpacked", "via": via, "case": result.get("case", ""),
                  "classification": verdict.get("classification", ""), "subtype": verdict.get("subtype", ""),
                  "confidence": verdict.get("confidence", 0), "score": verdict.get("score", 0), "error": ""}
        entry = next((item for item in done if item.get("sha256") == record["sha256"]), {})
        return ({"status": "unpacked by a learned recipe", "packer": "known to the knowledge base ({0})".format(entry.get("id") or "learned recipe"),
                 "method": "learned", "via": via, "file": path.name, "recipe": entry.get("id", "")}, [record])
    try:
        failed += learned_lib.misses(case, copy.read_bytes())
    except Exception as exc:  # never blocks the verdict
        timings["learned_recipes_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
    return ({"failed": failed}, []) if failed else None


#: what each pipeline step is doing, for the live status line of a running job (stderr; stdout keeps the JSON)
STEP_TEXT = {
    "static_unpack": "checking for a known packer",
    "unpacked_first": "unpacked: now analysing the unpacked program",
    "signatures": "scanning with the YARA and family rules",
    "layer_peel": "peeling layers (decrypt, decompress, decode, carve)",
    "dotnet": "reading the .NET code",
    "overview": "decompiling with Ghidra (the longest step)",
    "local_verdict": "weighing the evidence",
    "children": "analysing the files recovered from it",
    "family": "running the family packs",
}


def progress(text: str, chain: Tuple[str, ...] = ()) -> None:
    """One status line: ``[step] ...``, indented per child level (the UI shows the latest)."""
    print("[step] {0}{1}".format("child: " * len(chain), text), file=sys.stderr, flush=True)


def _dynamic_image(case: Path) -> Optional[Path]:
    """The main-image dump of an earlier, confirmed mal_unpack run ([DYNAMIC]): the largest PE it dumped, or None."""
    from engine.unpack import static_unpack

    best = None
    for item in static_unpack.load_index(case):
        path = Path(case) / static_unpack.FOLDER / str(item.get("file") or "")
        if item.get("method") == "dynamic" and path.is_file() and (best is None or path.stat().st_size > best.stat().st_size):
            best = path
    return best


def _emulated_unpack(config: Dict[str, Any], case: Path, unpacked: Dict[str, Any], chain: Tuple[str, ...]) -> Dict[str, Any]:
    """The emulated unpack of a known packer ({} when none applies). Never raises."""
    from engine.unpack import emu_unpack

    from engine.unpack import static_unpack

    if any(str(item.get("sha256")) == case.name for parent in chain
           for item in static_unpack.load_index(case.parent / parent)):
        return {}   # this file is the unpacked image of its parent: never emulate the program itself
    try:
        data = (case / "sample.bin").read_bytes()
        packer = "UPX" if unpacked.get("packer") == "UPX" else emu_unpack.known_packer(data)
        if not packer:
            return {}
        confirm = case.name if case.name in EMULATE_CONFIRMED else ""
        if confirm or (config.get("emulation") or {}).get("auto_unpack") is True:
            progress("packed with {0}: unpacking by emulation (only the stub runs, it stops at the original entry point)".format(packer), chain)
        result = emu_unpack.auto(config, case, packer, confirm)
        if str(result.get("status") or "").startswith("unpacked"):
            progress("unpacked {0}: {1}".format(packer, result.get("status")), chain)
        elif confirm:
            progress("the emulated unpack of {0} did not finish: {1}".format(packer, str(result.get("status"))[:120]), chain)
    except Exception as exc:   # never stops the triage
        return {"status": "error: {0}: {1}".format(type(exc).__name__, str(exc)[:200]), "method": "emulated"}
    result["method"] = "emulated"
    if unpacked.get("status") and packer == "UPX":
        result["static"] = unpacked.get("status")
    return result


#: a packed file with more appended data than this is analysed itself too: the overlay is not in the unpacked image
MAX_WRAPPER_OVERLAY = 512


def _overlay_size(path: Path) -> int:
    import pefile

    try:
        pe = pefile.PE(str(path), fast_load=True)
        start = pe.get_overlay_data_start_offset()
        return 0 if start is None else max(0, path.stat().st_size - start)
    except Exception:
        return MAX_WRAPPER_OVERLAY + 1   # unsure: analyse it


#: a section at least this entropic is compressed or encrypted; a custom crypter has most of its code that way and
#: imports little more than the loader primitives
CRYPTER_ENTROPY = 7.2
CRYPTER_MAX_IMPORTS = 12


def _import_count(path: Path) -> int:
    import pefile

    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        return sum(len(item.imports) for item in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))
    except Exception:
        return 1 << 20


def _hold_for_unpack(config: Dict[str, Any], copy: Path, pe: Any, unpacked: Dict[str, Any], rules: Any) -> Dict[str, Any]:
    """Why the packed file waits for an unpack instead of being analysed, or {} (analyse it)."""
    if pe is None or getattr(pe, "signature_verified", False) or getattr(pe, "is_dotnet", False):
        return {}
    if any("pack" not in "{0} {1}".format(hit.rule, hit.family).lower() for hit in rules.hits):
        return {}   # a family rule already matches the packed file: analyse it
    case = copy.parent
    learned = (case / "learned").is_dir() and any((case / "learned").iterdir())
    if learned or (case / "layers" / "recipes.json").is_file():
        return {}   # a decode recipe (the AI's, or a learned one) recovered the payload: analyse the file with it
    status = str(unpacked.get("status") or "")
    if unpacked.get("method") == "emulated" and status.startswith("skipped"):
        return {"packer": unpacked.get("packer"), "method": "emulated", "status": status}
    dynamic = config.get("dynamic") if isinstance(config.get("dynamic"), dict) else {}
    if unpacked.get("method") == "emulated" and status.startswith("failed") and dynamic.get("enabled") is True:
        # the emulated unpack was tried and did not reach the OEP: the next tool is mal_unpack
        return {"packer": unpacked.get("packer"), "method": "dynamic",
                "status": "the emulated unpack {0}; dump it with mal_unpack".format(status)}
    executable = [item for item in pe.sections if item.executable and item.raw_size > 0]
    raw = sum(item.raw_size for item in executable)
    hot = sum(item.raw_size for item in executable if item.entropy >= CRYPTER_ENTROPY)
    if raw and hot >= raw / 2 and not unpacked.get("packer") and dynamic.get("enabled") is True \
            and _import_count(copy) <= CRYPTER_MAX_IMPORTS:
        return {"packer": "unknown packer / crypter", "method": "dynamic",
                "status": "not unpacked: no static or emulated unpacker knows it; dump it with mal_unpack"}
    return {}


def _packed_pending(config: Dict[str, Any], case: Path, copy: Path, original: str, hashes: Dict[str, Any], extras: Any,
                    hold: Dict[str, Any], rules: Any, peeled: Any, pe: Any, timings: Dict[str, Any],
                    cases_dir: Optional[Path], rescan: bool, chain: Tuple[str, ...]) -> Dict[str, Any]:
    """A packed file that waits for its unpack: rule hits, the statically recovered payloads as child cases, and the
    steps to unpack it. Its stub is not analysed: that would take minutes and say nothing about the program."""
    from engine.unpack import children

    started = time.monotonic()
    progress("packed with {0}: not unpacked, so the stub is not analysed".format(hold.get("packer") or "a packer"), chain)
    records: List[Dict[str, Any]] = []
    summary = peeled.summary if peeled is not None else {}
    for path in children.plan(case, summary, depth=len(chain)) if children.depth_of(chain)[1] else []:
        done = _child(path, path.name, cases_dir, rescan, chain + (case.name,))
        records.append(dict(children.child_record(case, path, done), error=done.get("error", "")))
    timings["children"] = round(time.monotonic() - started, 2)
    packer = str(hold.get("packer") or "a packer")
    verdict = {
        "classification": "SUSPICIOUS-INCONCLUSIVE", "subtype": "Packed - not unpacked yet", "confidence": 50, "score": 0,
        "headline": "Packed with {0}: unpack it first (the packer stub is not analysed)".format(packer),
        "family_rules": [{"rule": hit.rule, "family": hit.family, "source": hit.source, "user": hit.user, "functions": []}
                         for hit in rules.hits],
        "final_payloads": summary.get("final_payloads", []),
        "hidden_indicators": summary.get("hidden_indicators", []),
        "decided_by": "local", "ai_raised": False, "static_unpack": dict(hold),
        "yara": {"status": "skipped", "reason": "the packed file waits for its unpack: the rule belongs to the unpacked program"},
        "notes": ["{0}: {1}; the stub was not analysed (Ghidra skipped)".format(packer, hold.get("status"))],
    }
    verdict = children.combine(verdict, records, pe=pe)
    sections = [{"name": item.name, "entropy": round(item.entropy, 2), "executable": item.executable}
                for item in getattr(pe, "sections", ())]
    facts = {"engine": __version__, "original_path": original, "hashes": hashes, "route": "packed-pending",
             "pe_extras": extras, "packing": {"packer": packer, "unpack": hold, "sections": sections},
             "rule_scan": rules, "layers": summary, "timings": timings}
    text = "{0}\n\n{1}".format(verdict["headline"], verdict["notes"][0])
    for item in sections:
        text += "\n  section {0}: entropy {1}{2}".format(item["name"], item["entropy"], ", executable" if item["executable"] else "")
    for hit in rules.hits:
        text += "\n  rule on the packed file: {0} ({1})".format(hit.rule, hit.source)
    for item in records:
        text += "\n  recovered statically: {0} {1} ({2})".format(str(item.get("sha256"))[:16], item.get("classification"), item.get("via"))
    verdict = _finish(config, case, verdict, facts, text, chain)
    return {"case": str(case), "route": "packed-pending", "verdict": verdict, "timings": timings}


def _child_decides(early: List[Dict[str, Any]]) -> bool:
    return any(item.get("how") == "unpacked" and item.get("classification") and not item.get("error") for item in early)


def _packed_wrapper(config: Dict[str, Any], case: Path, copy: Path, original: str, hashes: Dict[str, Any],
                    extras: Any, unpacked: Dict[str, Any], early: List[Dict[str, Any]], timings: Dict[str, Any],
                    chain: Tuple[str, ...]) -> Dict[str, Any]:
    """The verdict of a packed file whose unpacked program is a child case: the child's, with the parent's rule hits."""
    started = time.monotonic()
    rules = yara_scan.scan(config, copy)
    timings["signatures"] = round(time.monotonic() - started, 2)
    child = next(item for item in early if item.get("how") == "unpacked" and item.get("classification"))
    try:
        shown = json.loads((Path(str(child.get("case"))) / "verdict.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        shown = {}
    emulated = unpacked.get("method") == "emulated"
    tag = str(unpacked.get("tag") or "[EMULATED]") if emulated else ""
    if unpacked.get("method") == "dynamic":
        tag = str(unpacked.get("tag") or "[DYNAMIC]")
    if unpacked.get("method") == "learned":
        tag = "(static, {0})".format(unpacked.get("recipe") or "learned recipe")
    how = "{0}{1}".format(unpacked.get("packer") or "packer", " stub emulated " + tag if emulated else
                          " dumped by mal_unpack " + tag if unpacked.get("method") == "dynamic" else
                          " decrypted by a learned recipe " + tag if unpacked.get("method") == "learned" else " unpacked statically")
    keys = ("classification", "subtype", "confidence", "score", "band", "band_label", "family_hints", "evidence",
            "confidence_factors", "language", "hidden_indicators", "final_payloads", "fingerprint_matches",
            "functionality", "functionality_detail", "shows_text", "categories")
    verdict = {key: shown[key] for key in keys if key in shown}
    verdict.update({key: child[key] for key in ("classification", "subtype", "confidence", "score") if child.get(key)})
    verdict.update(
        headline="Packed with {0}: the verdict is the unpacked program's (child case {1})".format(
            unpacked.get("packer") or "a packer", str(child.get("sha256") or "")[:12]),
        family_rules=[{"rule": hit.rule, "family": hit.family, "source": hit.source, "user": hit.user, "functions": []}
                      for hit in rules.hits],
        decided_by="unpacked child", ai_raised=False, children=early, static_unpack=unpacked,
        yara={"status": "skipped", "reason": "the packed file is not analysed: the rule belongs to the unpacked child case"},
        notes=["{0}; the packed file was not analysed further (its program is the child case)".format(how)])
    if emulated:
        verdict["emulated_unpack"] = {key: unpacked.get(key) for key in (
            "tag", "packer", "oep_rva", "oep_section", "entry_section", "imports", "instructions", "static")}
    facts = {"engine": __version__, "original_path": original, "hashes": hashes, "route": "packed-wrapper",
             "pe_extras": extras, "packing": {"packer": unpacked.get("packer"), "unpacked": how,
                                              "image": (unpacked.get("unpacked") or {}).get("file", "") or unpacked.get("file", "")},
             "rule_scan": rules, "timings": timings}
    text = "{0}\n\n{1}\n  unpacked program: child case {2} ({3} {4})".format(
        verdict["headline"], verdict["notes"][0], child.get("sha256"), child.get("classification"), child.get("subtype", ""))
    for hit in rules.hits:
        text += "\n  rule on the packed file: {0} ({1})".format(hit.rule, hit.source)
    verdict = _finish(config, case, verdict, facts, text, chain)
    return {"case": str(case), "route": "packed-wrapper", "verdict": verdict, "timings": timings}


def _keep_ai(case: Path, verdict: Dict[str, Any]) -> Dict[str, Any]:
    """A re-triage rewrites verdict.json from the local engine: keep what an earlier AI investigation of this same
    sample added (its findings, checked against the case when they came in). Its raise still only raises: it is kept
    while the new local verdict is lower, and dropped once the engine reaches the same class on its own."""
    from ida_ai_malware_analyst_plugin.analysis.ai_verdict import _RANK

    try:
        old = json.loads((case / "verdict.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return verdict
    if not old.get("ai_findings"):
        return verdict
    for key in _AI_FIELDS:
        if old.get(key) and not verdict.get(key):
            verdict[key] = old[key]
    if old.get("ai_raised") and _RANK.get(str(old.get("classification")), 0) > _RANK.get(str(verdict.get("classification")), 0):
        verdict["local_verdict"] = {key: verdict.get(key) for key in ("classification", "subtype", "confidence", "score", "band")}
        verdict.update({key: old.get(key) for key in _RAISED_FIELDS if key in old})
    elif old.get("ai_refined") and old.get("classification") == verdict.get("classification") and old.get("subtype"):
        verdict["local_verdict"] = {key: verdict.get(key) for key in ("classification", "subtype", "confidence", "score", "band")}
        verdict.update(subtype=old["subtype"], ai_refined=True)
    verdict["notes"] = list(verdict.get("notes") or []) + ["AI findings of an earlier investigation kept (ai.json)"]
    return verdict


def _finish(config: Dict[str, Any], case: Path, verdict: Dict[str, Any], facts: Dict[str, Any], text: str,
            chain: Tuple[str, ...]) -> Dict[str, Any]:
    """Final class, files, the optional AI step, and the report. Shared by the PE and non-PE routes."""
    from engine.analysis import final_verdict
    from engine.report import writer

    plain = _jsonable(facts)
    verdict = dict(_jsonable(verdict), engine=__version__, engine_build=engine_build(), inputs=analysis_inputs(config))
    verdict = final_verdict.finalize(_keep_ai(case, verdict), plain)
    progress("verdict: {0}{1}".format(verdict.get("final"), " (" + str(verdict.get("subtype")) + ")" if verdict.get("subtype") else ""), chain)
    _write(case / "facts.json", plain)
    _write(case / "verdict.json", verdict)
    earlier_ai = bool(verdict.get("ai_findings")) and (case / "ai.json").is_file()
    if earlier_ai:   # a re-triage keeps the earlier investigation: Investigate with AI runs a new one on purpose
        pass
    elif config.get("ai", {}).get("enabled") is True and AI_AFTER_TRIAGE and not chain:
        from engine.ai import session

        try:
            session.investigate(config, case)
            verdict = final_verdict.finalize(json.loads((case / "verdict.json").read_text(encoding="utf-8")), plain)
        except Exception as exc:  # an AI failure never loses the local verdict
            verdict["notes"] = list(verdict.get("notes") or []) + ["AI step failed: {0}".format(str(exc)[:200])]
        _write(case / "verdict.json", verdict)
    lines = ["FINAL: {0} - {1}".format(verdict["final"], verdict["reason"])]
    lines += ["  next step: " + verdict["next_step"]] if verdict.get("next_step") else []
    lines += ["  why clean: " + item for item in verdict.get("justification") or []]
    lines += ["  warning: " + item for item in verdict.get("warnings") or []]
    for item in verdict.get("children") or []:
        lines.append("  contains {0}: {1} {2} ({3})".format(str(item.get("sha256") or item.get("name"))[:60],
                                                           item.get("classification") or "no verdict",
                                                           item.get("subtype", ""), item.get("via", "")))
    if not text.startswith(str(verdict.get("headline"))) and verdict.get("headline"):
        lines += ["", str(verdict["headline"]) + "  (after child cases / family pack / AI; the local text follows)"]
    (case / "triage.md").write_text("\n".join(lines) + "\n\n" + text, encoding="utf-8")
    try:
        writer.write(case)
    except Exception as exc:  # the report never blocks the verdict
        (case / "logs").mkdir(exist_ok=True)
        (case / "logs" / "report_error.log").write_text(repr(exc), encoding="utf-8")
        verdict["report_error"] = str(exc)[:200]
        _write(case / "verdict.json", verdict)
    return verdict


def _run_nonpe(config: Dict[str, Any], copy: Path, case: Path, name: str, original: str, hashes: Dict[str, Any], rules: Any,
               peeled: Any, timings: Dict[str, float], cases_dir: Optional[Path], rescan: bool,
               chain: Tuple[str, ...]) -> Dict[str, Any]:
    from engine.intake import kinds, nonpe
    from engine.unpack import children

    started = time.monotonic()
    result = nonpe.run(config, copy, case, peeled.unpack, rules, name=name)
    timings["non_pe"] = round(time.monotonic() - started, 2)
    verdict = result["verdict"]
    archive = result["kind"] in kinds.ARCHIVE_KINDS       # scripts / documents inside archives are already analysed
    wanted = [item for item in result["children"] if not archive or item["kind"] in kinds.PE_KINDS]
    learned: Dict[str, Any] = {}
    try:
        from engine.knowledge import recipes as learned_lib

        outputs, done = learned_lib.apply(case, copy.read_bytes())
        for path, via in outputs:
            wanted.insert(0, {"path": str(path), "name": path.name, "sha256": file_hashes(path)["sha256"], "where": via,
                              "kind": "decoded"})
        if done:
            learned["recipes"] = done
    except Exception as exc:  # never blocks the verdict
        timings["learned_recipes_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
    trusted = result["summary"]["signature"]["status"] == "valid"
    records: List[Dict[str, Any]] = []
    if wanted and not trusted and children.depth_of(chain)[1]:
        started = time.monotonic()
        for item in wanted[:children.MAX_CHILDREN]:
            done = _child(Path(item["path"]), item["name"], cases_dir, rescan, chain + (case.name,))
            record = {key: (done["verdict"] or {}).get(key) for key in (
                "classification", "subtype", "confidence", "score", "band", "band_label")}
            records.append(dict({key: value for key, value in record.items() if value is not None}, name=item["name"],
                                sha256=item["sha256"], via=item["where"], case=done["case"], error=done.get("error", "")))
        timings["children"] = round(time.monotonic() - started, 2)
        verdict = nonpe.combine(verdict, records)
    verdict["children"] = records
    skipped = len(wanted) - len(records)
    if skipped > 0:
        verdict["notes"] = list(verdict.get("notes") or []) + ["{0} contained file(s) not triaged ({1})".format(
            skipped, "the container has a valid signature" if trusted else "limit of {0} per file, depth {1}".format(
                children.MAX_CHILDREN, children.MAX_DEPTH))]
    facts = {"engine": __version__, "original_path": original, "hashes": hashes, "route": "non-pe", "kind": result["kind"],
             "nonpe": result["summary"], "rule_scan": rules, "layers": peeled.summary, "timings": timings}
    if learned:
        facts["learned"] = learned
    verdict = _finish(config, case, verdict, facts, result["text"], chain)
    return {"case": str(case), "route": "non-pe", "verdict": verdict, "timings": timings}


def run(sample: Path, cases_dir: Optional[Path] = None, rescan: bool = False, chain: Tuple[str, ...] = (),
        name: str = "", fresh: bool = False) -> Dict[str, Any]:
    """Triage one file. ``chain``: SHA-256 of the containers it came out of; ``name``: its original file name.
    A case already analysed with the same engine, rules and learned data is returned as it is, unless ``rescan``
    (Ghidra again too) or ``fresh`` (analyse again, keep the Ghidra export: after an unpack added images to the case)."""
    from engine.analysis import local_triage, peel_step, toolchain
    from engine.deobf import annotations
    from engine.unpack import children, recipe_runner
    from ida_ai_malware_analyst_plugin.analysis import local_unpack
    from ida_ai_malware_analyst_plugin.analysis.pe_static import parse_pe_file

    config = load_config()
    global AI_AFTER_TRIAGE
    AI_AFTER_TRIAGE = AI_AFTER_TRIAGE or (config.get("ai") or {}).get("auto_after_triage") is True
    case = prepare_case(Path(sample), cases_dir)
    copy = case / "sample.bin"
    original = _original(Path(sample), case)
    timings: Dict[str, Any] = {}
    if not rescan and not fresh:
        # already analysed with the same engine, rules and learned data: nothing could come out differently, so the
        # stored case is shown as it is (a changed rule file, a new recipe or an engine update runs it again)
        started = time.monotonic()
        recorded = _reusable(case, analysis_inputs(config))
        if recorded is not None:
            try:
                route = json.loads((case / "facts.json").read_text(encoding="utf-8")).get("route") or "reused"
            except (OSError, ValueError):
                route = "reused"
            route = route.get("route", "reused") if isinstance(route, dict) else route
            return {"case": str(case), "route": route, "verdict": recorded, "reused": True,
                    "timings": {"reused": round(time.monotonic() - started, 2)}}

    def timed(label: str, action: Callable[[], Any]) -> Any:
        started = time.monotonic()
        if label in STEP_TEXT:
            progress(STEP_TEXT[label], chain)
        try:
            return action()
        finally:
            timings[label] = round(time.monotonic() - started, 2)

    hashes = file_hashes(copy)
    extras = timed("intake", lambda: pe_extras.analyse(copy, case) if hashes["is_pe"] else {})

    # a known packer with a static unpacker (UPX) is unpacked FIRST: the unpacked program is analysed in full (strings,
    # rules, Ghidra) as a child case before the packed file, and the parent's verdict comes from it
    from engine.unpack import static_unpack

    unpacked = timed("static_unpack", lambda: static_unpack.auto(config, case)) if hashes["is_pe"] else {}
    early: List[Dict[str, Any]] = []
    image = _unpacked_image(case, unpacked)
    if image is None and hashes["is_pe"]:
        # another known packer, or UPX that upx -d refused: emulate only its stub up to the original entry point
        # ([EMULATED], behind the gate, with the analyst's standing consent emulation.auto_unpack)
        unpacked = timed("emulated_unpack", lambda: _emulated_unpack(config, case, unpacked, chain)) or unpacked
        image = _unpacked_image(case, unpacked)
    if image is None and hashes["is_pe"]:
        # a packer no unpacker here knows: the dump of a confirmed mal_unpack run is the unpacked program
        image = _dynamic_image(case)
        if image is not None:
            unpacked = {"status": "unpacked by mal_unpack", "packer": str(unpacked.get("packer") or "unknown packer / crypter"),
                        "method": "dynamic", "file": image.name, "tag": "[DYNAMIC]"}
    if image is not None and children.depth_of(chain + (case.name,))[1]:
        def unpacked_first() -> None:
            done = _child(image, image.name, cases_dir, rescan, chain + (case.name,))
            early.append(dict(children.child_record(case, image, done), error=done.get("error", "")))

        timed("unpacked_first", unpacked_first)
    if _child_decides(early) and _overlay_size(copy) <= MAX_WRAPPER_OVERLAY:
        # the unpacked program was analysed in full: the packed file is that program plus its packer stub, so it is
        # not analysed again (no Ghidra on the stub); only when the unpack fails is the packed file analysed itself
        return _packed_wrapper(config, case, copy, original, hashes, extras, unpacked, early, timings, chain)
    rules = timed("signatures", lambda: yara_scan.scan(config, copy))
    known = {hit.family for hit in rules.hits}
    pe = parse_pe_file(str(copy)) if hashes["is_pe"] else None

    # packed and not unpacked (no consent for the emulated unpack yet, or a custom crypter that needs mal_unpack): the
    # stub is not analysed (no layer peel, no Ghidra on it: both would take minutes on packed data and say nothing about
    # the program); rule hits and files recovered statically before are still reported
    hold = _hold_for_unpack(config, copy, pe, unpacked, rules) if case.name not in ANALYSE_STUB else {}
    if hold and not early:
        # the knowledge base knows this packer / crypter: an active learned recipe decrypts the program statically, so
        # it is analysed in full as the unpacked child and decides the verdict (no unpack, no approval, no stub analysis)
        decoded = _learned_unpack(case, copy, cases_dir, rescan, chain, timings)
        if decoded and decoded[1]:
            decoded[0]["packer"] = str(hold.get("packer") or "packer")
            return _packed_wrapper(config, case, copy, original, hashes, extras, decoded[0], decoded[1], timings, chain)
        if decoded:   # a learned recipe recognised this packer / crypter but could not unpack this file: say so
            hold = dict(hold, learned_failed=decoded[0]["failed"], status="{0}; the learned recipe {1} recognised it but "
                        "did not unpack it ({2})".format(hold.get("status"), decoded[0]["failed"][0]["id"],
                                                         decoded[0]["failed"][0]["reason"]))
    if hold and not early:
        return _packed_pending(config, case, copy, original, hashes, extras, hold, rules, None, pe, timings, cases_dir,
                               rescan, chain)

    # L1b: static layer peel (decrypt / decompress / decode / carve) + rule rescan of the layers
    def peel() -> Any:
        try:
            return peel_step.run(config, copy, case, pe, known)
        except Exception as exc:  # the peel never blocks the rest of the pipeline
            return peel_step.PeelStep(local_unpack.LocalUnpack(note="layer peel failed: {0}".format(str(exc)[:160])), {})

    peeled = timed("layer_peel", peel)
    try:
        recipe_runner.merge(case)   # the peel rewrote layers.json: put earlier recipe outputs back
    except Exception as exc:
        timings["recipe_error"] = str(exc)[:200]

    if not hashes["is_pe"]:
        return _run_nonpe(config, copy, case, name or Path(original).name, original, hashes, rules, peeled, timings, cases_dir,
                          rescan, chain)

    # .NET route: IL assessment, resources peeled with keys from the IL, embedded assemblies, ILSpy C#
    from engine.dotnet import overview as il_overview, route as dotnet_route

    dotnet_step = None
    if dotnet_route.is_dotnet(copy.read_bytes()[:64 * 1024 * 1024]):
        try:
            dotnet_step = timed("dotnet", lambda: dotnet_route.run(config, copy, case, pe, known))
        except Exception as exc:  # the .NET route never blocks the rest of the pipeline
            timings["dotnet_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
    unpack = peeled.unpack if dotnet_step is None else dotnet_route.merge(peeled.unpack, dotnet_step.unpack)
    # content signals in the decoded files (wallet-address pools, BIP39 wordlist) and geolocation services
    from engine.analysis import content_scan

    unpack = timed("content_scan", lambda: content_scan.apply(unpack, case, copy, pe))

    # toolchain step: Go buildinfo, Rust crates, Delphi forms, VB6 objects, AutoIt script, PyInstaller TOC, C++ RTTI ...
    lang_results: List[Any] = []
    lang_children: List[Tuple[Path, str]] = []

    def toolchain_step() -> Any:
        from dataclasses import replace as _replace
        from engine import lang

        data = copy.read_bytes()
        early: Dict[str, Any] = {}
        try:
            early = {"toolchain": toolchain.detect(_jsonable({"pe": pe, "pe_extras": extras}), {}, data)}
        except Exception as exc:
            timings["lang_detect_error"] = str(exc)[:200]
        folder = case / "lang" / "children"
        _clear_folder(folder)       # children of an earlier run must not be reused
        lang_results.extend(lang.run(data, case, early, float(config.get("lang", {}).get("seconds", 300))))
        for result in lang_results:
            for child_name, blob in result.children[:children.MAX_CHILDREN]:
                folder.mkdir(parents=True, exist_ok=True)
                target = folder / "{0}_{1}".format(result.toolchain, re.sub(r"[^\w.\-]", "_", child_name)[:80])
                target.write_bytes(blob)
                lang_children.append((target, "{0} step: {1}".format(result.toolchain, child_name)))
        found = tuple(item for result in lang_results for item in result.findings)
        lines = tuple("{0}: {1}".format(result.toolchain, line) for result in lang_results for line in result.lines[:20])
        return _replace(unpack, findings=tuple(unpack.findings) + found, lines=tuple(unpack.lines) + lines)

    try:
        unpack = timed("toolchain_step", toolchain_step)
    except Exception as exc:  # never blocks the verdict
        timings["lang_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
    learned: Dict[str, Any] = {}

    def learned_recipes() -> None:
        from engine.knowledge import recipes as learned_lib

        outputs, done = learned_lib.apply(case, copy.read_bytes())
        lang_children[:0] = outputs     # decoded by a learned recipe: triaged first
        if done:
            learned["recipes"] = done

    try:
        timed("learned_recipes", learned_recipes)
    except Exception as exc:  # never blocks the verdict
        timings["learned_recipes_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
    route_name = "dotnet-pe" if dotnet_step is not None else "native-pe"

    # L6 first: a known family's pack runs before the generic analysis
    family = timed("family", lambda: _family(config, copy, case, hashes, rules, peeled.summary))

    # L2: pure IL gets its overview from the metadata, everything else from Ghidra
    if rescan and (case / "ghidra_raw.json").is_file():
        (case / "ghidra_raw.json").unlink()

    def overview() -> Path:
        raw = None
        if dotnet_step is not None and config.get("dotnet", {}).get("skip_ghidra", True):
            raw = il_overview.build(copy, case / "dotnet" / runner.DOTNET_RAW)
        return raw or runner.export(config, copy, case)

    raw = timed("overview", overview)
    timings["overview_source"] = "il-metadata" if raw.name == runner.DOTNET_RAW else "ghidra"

    # L2 library identification (FLIRT, Go pclntab, Rust paths, CRT startup / runtime strings, propagation) and the
    # APIs author code reaches through library code; on a cached export too (idempotent)
    libid_stats: Dict[str, Any] = {}
    if raw.name != runner.DOTNET_RAW:
        def library_step() -> None:
            from engine.analysis import libid

            libid_stats.update(libid.run(raw, copy, config))

        try:
            timed("libid", library_step)
        except Exception as exc:  # never blocks the verdict: Ghidra's own library marks stay
            timings["libid_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])

    # L2: encrypted string tables ({ptr, len} arrays, RC4/XOR, optional per-entry key): decoded strings join the export
    table_facts: Dict[str, Any] = {}
    if raw.name != runner.DOTNET_RAW:
        def table_step() -> Any:
            from dataclasses import replace as _replace
            from engine.unpack import string_table

            found, more = string_table.step(case, raw, copy.read_bytes(),
                                            float(config.get("string_table", {}).get("seconds", 20)))
            table_facts.update(more)
            return _replace(unpack, findings=tuple(unpack.findings) + tuple(found)) if found else unpack

        try:
            unpack = timed("string_table", table_step)
        except Exception as exc:  # never blocks the verdict
            timings["string_table_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])

    # L2.5: whole-chain native patterns (file -> RWX -> run, host code patch, runas relaunch) over the call graph
    code_facts: Dict[str, Any] = {}
    if raw.name != runner.DOTNET_RAW:
        def code_step() -> Any:
            from dataclasses import replace as _replace
            from engine.analysis import code_patterns

            found, more = code_patterns.scan(raw, copy.read_bytes(), bool(getattr(pe, "is_dll", False)))
            code_facts.update(more)
            return _replace(unpack, findings=tuple(unpack.findings) + tuple(found)) if found else unpack

        try:
            unpack = timed("code_patterns", code_step)
        except Exception as exc:  # never blocks the verdict
            timings["code_patterns_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])

    def learned_rules() -> Any:
        from dataclasses import replace as _replace
        from engine.knowledge import rules as learned_rules_lib

        found, more = learned_rules_lib.apply(case, copy.read_bytes(), raw if raw.name != runner.DOTNET_RAW else None,
                                              "dotnet" if dotnet_step is not None else "native")
        learned.update(more)
        return _replace(unpack, findings=tuple(unpack.findings) + tuple(found)) if found else unpack

    try:
        unpack = timed("learned_rules", learned_rules)
    except Exception as exc:  # never blocks the verdict
        timings["learned_rules_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])

    # L3
    triage = timed("local_verdict", lambda: local_triage.run(raw, copy, rules, unpack, config))
    if not family.get("family") and triage.fingerprints.get("matches"):
        family = _family(config, copy, case, hashes, rules, peeled.summary, triage.fingerprints["matches"])
    if raw.name != runner.DOTNET_RAW:
        try:
            annotations.write(case, annotations.build(triage))
        except Exception as exc:
            timings["annotations_error"] = str(exc)[:200]

    outcome = triage.outcome
    summary = local_triage.summary(triage)
    facts = {
        "engine": __version__, "original_path": original, "hashes": hashes, "route": route_name,
        "dotnet": dotnet_step.summary if dotnet_step is not None else None,
        "pe": outcome.pe, "pe_extras": extras, "static_findings": outcome.static_findings, "packing": outcome.packing,
        "rule_scan": outcome.rule_scan, "layers": peeled.summary, "family": family, "fingerprints": triage.fingerprints,
        "timings": timings,
    }
    try:
        facts["toolchain"] = toolchain.detect(_jsonable(facts), summary, copy.read_bytes())
    except Exception as exc:
        facts["toolchain"] = {"toolchain": "unknown", "error": str(exc)[:200]}
    if code_facts:
        facts["code_patterns"] = code_facts
    if table_facts:
        facts["string_tables"] = table_facts
    if libid_stats:
        facts["libid"] = {key: value for key, value in libid_stats.items() if key not in ("key",)}
    if learned:
        facts["learned"] = learned
    facts["lang"] = {result.toolchain: {"facts": result.facts, "next_step": result.next_step,
                                        "children": [name for name, _blob in result.children]} for result in lang_results}
    _write(case / "overview.json", summary)
    local = outcome.verdict
    verdict = {
        "classification": local.classification, "subtype": local.subtype, "confidence": local.confidence,
        "headline": local.headline, "language": local.language,
        "author_functions": local.author_function_count, "total_functions": local.total_function_count,
        "family_hints": list(local.family_hints), "confidence_factors": list(local.confidence_factors),
        "family_rules": [{"rule": hit.rule, "family": hit.family, "source": hit.source, "user": hit.user,
                          "functions": ["0x{0:X} {1}".format(a, n) for a, n in hit.functions]}
                         for hit in tuple(outcome.rule_scan.hits) + tuple(unpack.rule_hits)],
        "final_payloads": peeled.summary.get("final_payloads", []),
        "hidden_indicators": peeled.summary.get("hidden_indicators", []),
        "fingerprint_matches": triage.fingerprints.get("matches", []),
        "similar_files": triage.fingerprints.get("file_matches", []),
        "decided_by": "local", "ai_raised": False,
    }
    if dotnet_step is not None:
        verdict["dotnet"] = {key: dotnet_step.summary.get(key) for key in (
            "assembly", "entry_point", "code_visible", "hidden_reason", "obfuscation", "findings", "payloads")}
        verdict["dotnet"]["decompiled"] = (dotnet_step.summary.get("decompiled") or {}).get("file", "")
    verdict.update(verdict_to_dict(local))
    try:   # what the program does, from the APIs its own functions call (the justification of a CLEAN verdict)
        from engine.analysis import functionality

        shown = _jsonable(summary)
        verdict["shows_text"] = functionality.text_examples(shown)
        verdict["functionality"] = functionality.paragraph(shown, pe, verdict["shows_text"])
        verdict["functionality_detail"] = functionality.describe(shown, pe)
    except Exception as exc:  # never blocks the verdict
        timings["functionality_error"] = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
    # the behaviour categories the evidence stands for: final_verdict decides a SUSPICIOUS file from them
    verdict["categories"] = sorted({str(item.category).split(":", 1)[-1] for item in local.evidence if item.weight > 0})
    if table_facts.get("indicators"):
        known = {(item.get("kind"), item.get("value")) for item in verdict.get("hidden_indicators") or []}
        verdict["hidden_indicators"] = list(verdict.get("hidden_indicators") or []) + [
            item for item in table_facts["indicators"] if (item["kind"], item["value"]) not in known]
    verdict = _apply_family(_jsonable(verdict), _jsonable(family))

    # whole-file static unpack (UPX, done first above): its image is already a child case
    if unpacked:
        verdict["static_unpack"] = unpacked
        verdict["notes"] = list(verdict.get("notes") or []) + ["static unpack ({0}): {1}{2}".format(
            unpacked.get("packer"), unpacked.get("status"),
            "; " + "; ".join(unpacked["tried"]) if unpacked.get("tried") and unpacked.get("status") != "unpacked" else "")]

    # child cases: decrypted / decoded / embedded executables, including a family pack's payloads
    planned = [(path, "") for path in children.plan(case, peeled.summary, depth=len(chain))]
    if children.depth_of(chain)[1]:
        for item in family.get("payloads") or []:
            path = _family_payload(case, item)
            if path is not None:
                planned.insert(0, (path, str(item.get("via") or "family pack")))
    # decompiled scripts of the toolchain step have their own quota (LANG_CHILD_SLOTS of the cap): layer candidates never
    # push them out; slots the layer candidates leave free go to further lang children
    reserved = min(len(lang_children), LANG_CHILD_SLOTS)
    planned = planned[:children.MAX_CHILDREN - reserved]
    planned += lang_children[:children.MAX_CHILDREN - len(planned)]
    lang_via = {str(path): via for path, via in lang_children}
    records = list(early)
    seen = {str(item.get("sha256")) for item in early}

    def triage_children() -> None:
        for path, via in planned:
            digest = file_hashes(path)["sha256"]
            if digest in seen:
                continue
            seen.add(digest)
            done = _child(path, path.name, cases_dir, rescan, chain + (case.name,))
            record = children.child_record(case, path, done)
            if str(path) in lang_via:
                record.update({"sha256": digest, "how": "decoded", "via": lang_via[str(path)]})
            elif via:
                record.update({"sha256": digest, "how": "decrypted", "via": "family pack: " + via})
            records.append(dict(record, error=done.get("error", "")))

    timed("children", triage_children)
    verdict = children.combine(verdict, records, pe=outcome.pe)
    verdict["yara"] = timed("yara", lambda: _build_rule(config, triage, copy, case, dotnet_step, unpack, verdict))

    text = triage.text
    if libid_stats:
        from engine.analysis import libid

        text = libid.insert_lines(text, libid.describe(libid_stats))
    if family.get("family"):
        text += "\n\nFamily pack: {0} ({1}, {2}); matched by {3}".format(
            family["family"], family.get("variant") or family.get("kind"), family.get("confidence"),
            "; ".join(str(item) for item in family.get("matched_by") or [])[:400])
        text += "\n  configuration: family\\family.json"
    for item in triage.fingerprints.get("matches") or []:
        text += "\n\nFunction fingerprints: {0} - {1:.0%} of the author code".format(item["family"], item["similarity"])
    if dotnet_step is not None:
        decompiled = dotnet_step.summary.get("decompiled") or {}
        text += "\n\n.NET route (static; dotnet\\dotnet.json):\n" + "\n".join("  " + line for line in dotnet_step.lines)
        text += "\n  decompiled C#: {0} ({1})".format(decompiled.get("file") or "-", decompiled.get("status", "?"))
        for item in dotnet_step.summary.get("resources", [])[:40]:
            text += "\n  resource {0}: {1}, {2:,} bytes{3}".format(item["name"], item.get("type", ""), item.get("size", 0),
                                                                  ", " + item["peeled"] if item.get("peeled") else "")
    for result in lang_results:
        text += "\n\nToolchain step ({0}; lang\\{0}.json):".format(result.toolchain)
        text += "".join("\n  " + line for line in result.lines[:20])
        if result.next_step:
            text += "\n  next: " + result.next_step
    if verdict["yara"].get("status") != "skipped":
        text += "\n\nYARA rule: {0} - {1}".format(verdict["yara"].get("rule") or "-", verdict["yara"].get("verification", ""))
        for weak in verdict["yara"].get("weaknesses", []):
            text += "\n  weakness: " + weak
    verdict = _finish(config, case, verdict, facts, text, chain)
    return {"case": str(case), "route": route_name, "verdict": verdict, "timings": timings}


LANG_CHILD_SLOTS = 2     # child-case slots kept for the toolchain step's decompiled scripts


def _clear_folder(folder: Path) -> None:
    """Delete a case sub-folder written by an earlier run (files may be read-only)."""
    def unlock(function: Callable[..., Any], path: str, _info: Any) -> None:
        Path(path).chmod(stat.S_IWRITE)
        function(path)

    if folder.is_dir():
        shutil.rmtree(folder, onerror=unlock)


def _family_payload(case: Path, item: Dict[str, Any]) -> Optional[Path]:
    """The router's payload file, only when it lies in the case folder and its hash is the recorded one."""
    root = (case / "family").resolve()
    for value in (item.get("path"), item.get("file")):
        if not value:
            continue
        for path in ([Path(value)] if Path(str(value)).is_absolute() else list(root.rglob(Path(str(value)).name))):
            path = path.resolve()
            if root in path.parents and path.is_file():
                try:
                    if path.read_bytes()[:2] == b"MZ" and file_hashes(path)["sha256"] == item.get("sha256"):
                        return path
                except OSError:   # blocked by antivirus: the hash and config stay in family.json
                    continue
    return None
