"""``yara_verify``: the §8 acceptance check. A rule enters a family pack only when every test passes.

    1. compiles together with the whole active rule set, with no duplicate rule name;
    2. matches every sample of its tier listed in ``families\\<family>\\samples.txt``;
    3. no hit on the clean corpus (recursive); an unfinished scan is not a pass;
    4. no match on the samples of the family's other tiers, unless the rule's ``tier`` metadata lists them.

Reads files only. ``check_text`` is the entry point; ``Acceptance.accepted`` is the decision.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from engine import ROOT
from engine.signatures import yara_scan
from engine.yara.builder import executable
from ida_ai_malware_analyst_plugin.core import yara_tool

_RULE = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w*)", re.M)
_COMMENT = re.compile(r"/\*.*?\*/", re.S)
CORPUS_TIMEOUT = 900.0


@dataclass
class Acceptance:
    rule: str
    tiers: Tuple[str, ...] = ()
    checks: List[Dict[str, Any]] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str) -> None:
        self.checks.append({"check": name, "ok": bool(ok), "detail": detail})

    @property
    def accepted(self) -> bool:
        return bool(self.checks) and all(item["ok"] for item in self.checks)

    def to_dict(self) -> Dict[str, Any]:
        return {"rule": self.rule, "tiers": list(self.tiers), "accepted": self.accepted, "checks": self.checks}


def rule_names(text: str) -> List[str]:
    return _RULE.findall(_COMMENT.sub(" ", text))


def rule_tiers(text: str, name: str) -> Tuple[str, ...]:
    """``tier = "build"`` / ``tier = "build,family"`` metadata of one rule."""
    match = re.search(r"^\s*(?:(?:private|global)\s+)*rule\s+" + re.escape(name) + r"\b(.*?)^\s*condition\s*:", text, re.M | re.S)
    found = re.search(r'^\s*tier\s*=\s*"([^"]+)"', match.group(1), re.M) if match else None
    return tuple(item.strip() for item in found.group(1).split(",") if item.strip()) if found else ()


def pack_samples(family_dir: Path) -> List[Tuple[str, str, str]]:
    """(tier, sha256, note) from samples.txt."""
    output = []
    try:
        lines = (family_dir / "samples.txt").read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return []
    for line in lines:
        parts = line.split("#", 1)[0].split(None, 2)
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[1]):
            output.append((parts[0], parts[1].lower(), parts[2] if len(parts) > 2 else ""))
    return output


def find_sample(sha256: str, cases: Optional[Path] = None) -> Optional[Path]:
    """A case copy, a peeled layer or a .NET payload with this hash."""
    cases = cases or ROOT / "cases"
    direct = cases / sha256 / "sample.bin"
    if direct.is_file():
        return direct
    for index in cases.glob("*/layers.json"):
        try:
            layers = json.loads(index.read_text(encoding="utf-8")).get("layers", [])
        except (OSError, ValueError):
            continue
        for layer in layers:
            path = index.parent / "layers" / str(layer.get("file") or "-")
            if layer.get("sha256") == sha256 and path.is_file():
                return path
    for path in cases.glob("*/dotnet/payloads/*_{0}.bin".format(sha256[:12])):
        return path
    return None


def corpus_folders(config: Dict[str, Any]) -> Tuple[str, ...]:
    return tuple(item for item in config.get("yara", {}).get("clean_corpus", []) if Path(item).is_dir())


def scan_corpus(yara: Path, rule_file: Path, names: Sequence[str], folders: Sequence[str],
                timeout: float = CORPUS_TIMEOUT) -> Tuple[Dict[str, List[str]], List[str]]:
    """(hits per rule, problems). Recursive, read-only, links not followed."""
    hits: Dict[str, List[str]] = {name: [] for name in names}
    problems = []
    for folder in folders:
        try:
            _code, out, _err = yara_tool._run_full([str(yara), "-r", "-w", "-N", "-p", "8", str(rule_file), folder], timeout)
        except subprocess.TimeoutExpired:
            problems.append("{0} not finished in {1:g} s".format(folder, timeout))
            continue
        except OSError as exc:
            problems.append("{0}: {1}".format(folder, exc))
            continue
        for line in out.splitlines():
            name, _, path = line.partition(" ")
            if name in hits:
                hits[name].append(path)
        # yara exits non-zero when some files are locked; a rule error is the only fatal case
        if "error: " in _err and str(rule_file) in _err:
            problems.append(_err.strip().splitlines()[0][:200])
    return hits, problems


def matching_rules(yara: Path, rule_file: Path, sample: Path) -> List[str]:
    code, out, err = yara_tool._run_full([str(yara), "-w", str(rule_file), str(sample)], 120.0)
    if code != 0:
        raise RuntimeError((err.strip() or "yara exit {0}".format(code)).splitlines()[0][:200])
    return [line.split(" ", 1)[0] for line in out.splitlines() if line.strip()]


def check_text(config: Dict[str, Any], text: str, family_dir: Path, default_tier: str = "", *,
               replacing: Sequence[Path] = (), cases: Optional[Path] = None, corpus: bool = True,
               extra_samples: Sequence[Tuple[str, str, str]] = ()) -> List[Acceptance]:
    """One :class:`Acceptance` per rule in ``text``. ``replacing``: rule files the text will replace
    (left out of the rule set). ``extra_samples``: samples.txt entries that will be added with the rule."""
    names = rule_names(text)
    results = [Acceptance(name, rule_tiers(text, name) or ((default_tier,) if default_tier else ())) for name in names]
    if not names:
        empty = Acceptance("(none)")
        empty.add("compile", False, "no rule in the text")
        return [empty]
    yara = executable(config)
    if yara is None:
        for item in results:
            item.add("compile", False, "yara64.exe not found: nothing can be verified")
        return results
    skip = {path.resolve() for path in replacing}
    others = [path for path in yara_scan.rule_files(config) if path.resolve() not in skip]
    taken = {}
    for path in others:
        for name in rule_names(path.read_text(encoding="utf-8", errors="replace")):
            taken.setdefault(name, path.name)
    samples = list(dict.fromkeys(list(pack_samples(family_dir)) + list(extra_samples)))
    work = Path(tempfile.mkdtemp(prefix="malnex_verify_"))
    try:
        rule_file = work / "rules.yar"
        rule_file.write_text(text, encoding="utf-8")
        blank = work / "empty.bin"
        blank.write_bytes(b"")
        alone, _o, alone_err = yara_tool._run_full([str(yara), "-w", str(rule_file), str(blank)], 120.0)
        together, _o, err = yara_tool._run_full([str(yara), "-w"] + [str(p) for p in others] + [str(rule_file), str(blank)], 180.0)
        if together != 0 and alone == 0 and str(rule_file) not in err:
            # the existing set has a problem of its own; names are still checked one by one below
            err = "compiles (the existing rule set does not: {0})".format((err.strip() or "?").splitlines()[0][:140])
            together = 0
        for item in results:
            if alone != 0:
                item.add("compile", False, (alone_err.strip() or "error").splitlines()[0].replace(str(rule_file), "rule")[:240])
            elif item.rule in taken or names.count(item.rule) > 1:
                item.add("compile", False, "duplicate rule name (also in {0})".format(taken.get(item.rule, "this file")))
            else:
                item.add("compile", together == 0, (err.strip() or "compiles with {0} other rule file(s)".format(len(others)))
                         .splitlines()[0][:240])
        if alone != 0:
            return results
        matched: Dict[str, Optional[List[str]]] = {}
        for _tier, sha, _note in samples:
            path = find_sample(sha, cases)
            try:
                matched[sha] = matching_rules(yara, rule_file, path) if path else None
            except (RuntimeError, OSError, subprocess.SubprocessError):
                matched[sha] = None
        for item in results:
            own = [sha for tier, sha, _n in samples if tier in item.tiers]
            missing = [sha[:12] for sha in own if matched[sha] is None]
            missed = [sha[:12] for sha in own if matched[sha] is not None and item.rule not in matched[sha]]
            if not item.tiers:
                item.add("samples", False, "no tier: add tier = \"...\" metadata")
            elif not own:
                item.add("samples", False, "no sample of tier {0} in samples.txt".format("/".join(item.tiers)))
            else:
                item.add("samples", not missing and not missed, "{0}/{1} matched{2}{3}".format(
                    len(own) - len(missing) - len(missed), len(own),
                    "; missed " + ", ".join(missed) if missed else "", "; not on disk " + ", ".join(missing) if missing else ""))
            wrong = [tier + " " + sha[:12] for tier, sha, _n in samples
                     if tier not in item.tiers and item.rule in (matched[sha] or ())]
            item.add("cross-tier", not wrong, "also matches " + ", ".join(wrong) if wrong else "no other tier matched")
        folders = corpus_folders(config)
        hits, problems = scan_corpus(yara, rule_file, names, folders) if corpus else ({}, ["skipped"])
        for item in results:
            found = hits.get(item.rule, [])
            ok = not found and not problems and bool(folders)
            detail = ("{0} hit(s): {1}".format(len(found), "; ".join(found[:3])) if found else
                      "0 hits" if folders else "no clean corpus configured") + (" in " + ", ".join(folders) if folders else "")
            item.add("clean corpus", ok, detail + ("; incomplete: " + "; ".join(problems) if problems else ""))
        return results
    finally:
        shutil.rmtree(work, ignore_errors=True)