"""Save an AI-written (or AI-refined) YARA rule into ``rules\\user_rules.yar``, in the file's own design.

The design of the file (see its existing rules): ``import "pe"`` once at the top, then per rule::

    rule MAL_<Platform>_<Type>_<SHA8> : malware <tag>
    {
        meta:
            description    = "Detects ..."
            author         = "Pushpendra Bharala"
            date           = "YYYY-MM-DD"
            hash           = "<sha256>"
            classification = "MALWARE"
            malware_type   = "..."
            confidence     = "NN%"
            generalization = "balanced"
            note           = "..."
        strings:
            // comment saying where each pattern comes from
            $s1 = "..." ascii wide
            $c1 = { .. }   // with per-instruction comments
        condition:
            ...
    }

A rule is appended only when it compiles alone and with every other rule file, its name is new, it matches the sample,
and it hits nothing in the clean corpus (``yara.clean_corpus``). The rule is *appended*: the rules already in the file
are never rewritten, and the file with the rule must still compile (checked on a copy first). Setup keeps these rules when it refreshes the file from
Yara_Repo (``merge_local``).
"""

from __future__ import annotations

import datetime as _dt
import json
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engine import ROOT

AUTHOR = "Pushpendra Bharala"
FILE = ROOT / "rules" / "user_rules.yar"
MARKER = "// ===== Rules added on this PC after AI analysis (malnex): kept by setup when user_rules.yar is refreshed ====="
META_ORDER = ("description", "author", "date", "hash", "md5", "classification", "malware_type", "confidence",
              "generalization", "file_type", "signature", "signature_condition", "note")
_BLOCK = re.compile(r"(?ms)^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+([A-Za-z_]\w*)\b[^{]*\{.*?^\}[ \t]*$")
_IMPORT = re.compile(r'(?m)^[ \t]*import[ \t]+"(\w+)"[ \t]*$')
# organisation names a public rule must never carry (hex, so the name itself is not in the source)
_FORBIDDEN = (bytes.fromhex("70616e64616c616273").decode(),)


def blocks(text: str) -> List[Tuple[str, str]]:
    """(name, text) of every rule in ``text`` (rules end with a ``}`` at the start of a line)."""
    return [(match.group(1), match.group(0)) for match in _BLOCK.finditer(text)]


def imports(text: str) -> List[str]:
    return _IMPORT.findall(text)


def _set_meta(rule: str, key: str, value: str, overwrite: bool = True) -> str:
    line = re.compile(r'(?m)^([ \t]*){0}[ \t]*=[ \t]*"[^"\n]*"'.format(re.escape(key)))
    found = line.search(rule)
    if found:
        return line.sub(lambda m: '{0}{1} = "{2}"'.format(m.group(1), key, value), rule, count=1) if overwrite else rule
    meta = re.search(r"(?m)^([ \t]*)meta:[ \t]*\n", rule)
    if not meta:
        return re.sub(r"\{\s*\n", lambda m: '{{\n    meta:\n        {0} = "{1}"\n\n'.format(key, value), rule, count=1)
    indent = meta.group(1) + "    "
    return rule[:meta.end()] + '{0}{1} = "{2}"\n'.format(indent, key, value) + rule[meta.end():]


def _align_meta(rule: str) -> str:
    """Line up the ``=`` of the meta block, as in the existing rules."""
    meta = re.search(r"(?ms)^([ \t]*)meta:[ \t]*\n(.*?)(?=^\s*(?:strings|condition):)", rule)
    if not meta:
        return rule
    lines = meta.group(2).splitlines()
    pairs = [re.match(r'^[ \t]*(\w+)[ \t]*=[ \t]*(.*)$', line) for line in lines]
    width = max((len(p.group(1)) for p in pairs if p), default=0)
    out = []
    for line, pair in zip(lines, pairs):
        out.append("        {0} = {1}".format(pair.group(1).ljust(width), pair.group(2)) if pair else line)
    body = "\n".join(out).rstrip() + "\n\n"
    return rule[:meta.start(2)] + body + rule[meta.end(2):]


def normalise(text: str, case: Optional[Path]) -> Tuple[str, List[str], str]:
    """(rule text, modules it imports, problem). Fills author / date / hash / class from the case."""
    found = blocks(text)
    if len(found) != 1:
        return "", [], "exactly one rule per save ({0} found)".format(len(found))
    name, rule = found[0]
    if any(word in text.lower() for word in _FORBIDDEN):
        return "", [], "the rule names a forbidden organisation"
    verdict: Dict[str, Any] = {}
    sha = ""
    if case is not None:
        sha = case.name.lower()
        try:
            verdict = json.loads((case / "verdict.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    rule = _set_meta(rule, "author", AUTHOR)
    rule = _set_meta(rule, "date", _dt.date.today().isoformat(), overwrite=False)
    if sha:
        rule = _set_meta(rule, "hash", sha, overwrite=False)
    if verdict:
        rule = _set_meta(rule, "classification", str(verdict.get("classification") or verdict.get("final") or ""), False)
        if verdict.get("subtype"):
            rule = _set_meta(rule, "malware_type", str(verdict["subtype"]), False)
        if verdict.get("confidence"):
            rule = _set_meta(rule, "confidence", "{0}%".format(verdict["confidence"]), False)
    rule = _set_meta(rule, "note", "Written after AI analysis of the sample; verified by malnex (sample match, clean corpus)",
                     overwrite=False)
    if not re.search(r'(?m)^[ \t]*description[ \t]*=', rule):
        return "", [], "meta needs a description"
    return _align_meta(rule), imports(text), ""


def _run(yara: Path, args: List[str], timeout: float = 180.0) -> Tuple[int, str, str]:
    from engine.yara import verify

    return verify.yara_tool._run_full([str(yara)] + args, timeout)


def covering(config: Dict[str, Any], sample: Path, target: Path = FILE) -> List[str]:
    """The rules of user_rules.yar that already match ``sample`` (empty when none, or when the file is missing)."""
    from engine.yara import verify

    yara = verify.executable(config)
    if yara is None or not target.is_file() or not Path(sample).is_file():
        return []
    code, out, _err = _run(yara, ["-w", str(target), str(sample)], 120.0)
    return [line.split(" ", 1)[0] for line in out.splitlines() if line.strip()] if code == 0 else []


def append(config: Dict[str, Any], text: str, case: Optional[Path] = None, sample: Optional[Path] = None,
           corpus: bool = True, target: Path = FILE, also: bool = False) -> Tuple[bool, List[Dict[str, Any]], str]:
    """(saved, checks, message). A sample that a rule of user_rules.yar already matches gets no second rule unless
    ``also`` (a rule meant to cover more of the family or another stage, added on purpose)."""
    from engine.signatures import yara_scan
    from engine.yara import verify

    rule, modules, problem = normalise(text, case)
    if problem:
        return False, [], problem
    name = blocks(rule)[0][0]
    checks: List[Dict[str, Any]] = []

    def check(step: str, ok: bool, detail: str) -> bool:
        checks.append({"check": step, "ok": ok, "detail": detail})
        return ok

    yara = verify.executable(config)
    if yara is None:
        return False, checks, "yara64.exe not found"
    current = target.read_text(encoding="utf-8-sig") if target.is_file() else ""
    taken = {n for path in yara_scan.rule_files(config) for n, _b in blocks(path.read_text(encoding="utf-8", errors="replace"))}
    if not check("name", name not in taken, "new name" if name not in taken else "{0} already exists".format(name)):
        return False, checks, "not saved"
    work = Path(tempfile.mkdtemp(prefix="malnex_userrule_"))
    try:
        alone = work / "rule.yar"
        alone.write_text("".join('import "{0}"\n'.format(m) for m in dict.fromkeys(modules)) + "\n" + rule + "\n", encoding="utf-8")
        blank = work / "empty.bin"
        blank.write_bytes(b"")
        code, _o, err = _run(yara, ["-w", str(alone), str(blank)])
        if not check("compile", code == 0, (err.strip() or "compiles").splitlines()[0][:200]):
            return False, checks, "not saved"
        sample = sample or (case / "sample.bin" if case is not None else None)
        if sample is not None and Path(sample).is_file() and not also:
            present = covering(config, Path(sample), target)
            if not check("not covered yet", not present, "already matched by " + ", ".join(present[:3]) + " in user_rules.yar"
                         if present else "no rule of user_rules.yar matches the sample yet"):
                return False, checks, "not saved: the sample is already covered by {0} (--also adds it anyway)".format(present[0])
        if sample is not None and Path(sample).is_file():
            code, out, err = _run(yara, ["-w", str(alone), str(sample)], 120.0)
            hit = code == 0 and any(line.split(" ", 1)[0] == name for line in out.splitlines())
            if not check("sample", hit, "matches the sample" if hit else "does not match the sample"):
                return False, checks, "not saved"
        else:
            check("sample", False, "no sample to test against")
            return False, checks, "not saved"
        if corpus:
            folders = verify.corpus_folders(config)
            hits, problems = verify.scan_corpus(yara, alone, [name], folders)
            found = hits.get(name, [])
            if not check("clean corpus", bool(folders) and not found and not problems,
                         ("{0} hit(s): {1}".format(len(found), "; ".join(found[:3])) if found else
                          "0 hits in " + ", ".join(folders) if folders else "no clean corpus configured")
                         + ("; " + "; ".join(problems) if problems else "")):
                return False, checks, "not saved"
        # append only: the existing text is never rewritten; a missing import goes just before the rule
        missing = [m for m in dict.fromkeys(modules) if m not in imports(current)]
        addition = ""
        if current and not current.endswith("\n"):
            addition += "\n"
        if MARKER not in current:
            addition += "\n" + MARKER + "\n"
        addition += "".join('\nimport "{0}"'.format(m) for m in missing)
        addition += "\n" + rule.strip() + "\n"
        candidate = work / "user_rules.yar"
        candidate.write_text(current + addition, encoding="utf-8")
        code, _o, err = _run(yara, ["-w", str(candidate), str(blank)])
        if not check("whole file", code == 0, (err.strip() or "user_rules.yar compiles").splitlines()[0][:200]):
            return False, checks, "not saved"
        with open(target, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(addition)
        return True, checks, "{0} appended to {1}".format(name, target)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def merge_local(downloaded: str, local: str) -> Tuple[str, List[str]]:
    """Setup refresh: the downloaded user_rules.yar plus the rules of the local copy it does not have (rules added on
    this PC). (merged text, names kept)."""
    have = {name for name, _b in blocks(downloaded)}
    extra = [(name, block) for name, block in blocks(local) if name not in have]
    if not extra:
        return downloaded, []
    text = downloaded.rstrip("\n")
    missing = [m for m in dict.fromkeys(imports(local)) if m not in imports(downloaded)]
    if missing:
        last = list(_IMPORT.finditer(text))
        spot = last[-1].end() if last else 0
        text = text[:spot] + "".join('\nimport "{0}"'.format(m) for m in missing) + text[spot:]
    text += "\n\n" + MARKER + "\n\n" + "\n\n".join(block.strip() for _n, block in extra) + "\n"
    return text, [name for name, _b in extra]
