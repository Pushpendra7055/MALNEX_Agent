"""Pick a family pack for a sample and run its static config extractor (design.md section 5).

Candidates come from rule hits, features.json (hashes, imphash, TLSH, structural markers) and fingerprint matches.
An extractor is a separate `python -I` process that only reads the sample copy. Its output is untrusted data:
the router checks sizes, names and paths and computes the payload hashes itself. A weak match (imphash, TLSH, marker)
counts only when the extractor then finds the family's structure. Nothing from the sample is executed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from engine import ROOT

FAMILIES = ROOT / "families"
MAX_JSON = 4 * 1024 * 1024
MAX_PAYLOAD = 64 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_PAYLOADS = 32
MAX_MARKER_BYTES = 64 * 1024 * 1024
MAX_CANDIDATES = 4
DEFAULT_TIMEOUT = 60.0
NOT_THIS_FAMILY = 3
_PACK = re.compile(r"[a-z0-9][a-z0-9_-]{1,40}")
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}")
#: evidence strength; from STRONG up the family is named even when the extractor fails
SCORES = {"sha256": 100, "body": 95, "rule": 90, "fingerprint": 85, "layer_rule": 80, "tlsh": 60, "marker": 55, "imphash": 40}
STRONG = 80


@dataclass
class Candidate:
    family: str
    score: int = 0
    tier: str = ""
    matched_by: List[str] = field(default_factory=list)
    layers: List[str] = field(default_factory=list)

    def add(self, kind: str, text: str, tier: str = "") -> None:
        if SCORES[kind] > self.score:
            self.score, self.tier = SCORES[kind], tier or self.tier
        self.tier = self.tier or tier
        if text not in self.matched_by:
            self.matched_by.append(text)


def _get(item: Any, name: str) -> Any:
    return item.get(name) if isinstance(item, dict) else getattr(item, name, None)


def pack_folder(family: str, families: Optional[Path] = None) -> Optional[Path]:
    """The pack folder, or None when the name or the resolved path leaves the families folder."""
    root = (families or FAMILIES).resolve()
    if not isinstance(family, str) or not _PACK.fullmatch(family):
        return None
    folder = root / family
    if not folder.is_dir() or folder.resolve().parent != root:
        return None
    return folder.resolve()


def load_packs(families: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    """Pack name -> {folder, features, rules, error}. A broken features.json disables matching for that pack only."""
    from engine.yara.verify import rule_names

    packs: Dict[str, Dict[str, Any]] = {}
    root = families or FAMILIES
    for item in sorted(root.iterdir()) if root.is_dir() else []:
        folder = pack_folder(item.name, root)
        if folder is None:
            continue
        pack: Dict[str, Any] = {"folder": folder, "features": {}, "rules": [], "error": ""}
        try:
            if (folder / "features.json").is_file():
                features = json.loads((folder / "features.json").read_text(encoding="utf-8-sig"))
                if not isinstance(features, dict) or not all(isinstance(t, dict) for t in features.get("tiers", [])):
                    raise ValueError("unexpected layout")
                pack["features"] = features
            if (folder / "rules.yar").is_file():
                pack["rules"] = rule_names((folder / "rules.yar").read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            pack["error"] = "features.json or rules.yar unreadable: {0}".format(str(exc)[:120])
        packs[item.name] = pack
    return packs


def _pattern(text: str) -> "re.Pattern[bytes]":
    """`48 8D 15 ?? ??` -> bytes regex."""
    parts = text.split()
    if not parts or not all(re.fullmatch(r"[0-9A-Fa-f]{2}|\?\?", part) for part in parts):
        raise ValueError("bad hex pattern: {0}".format(text[:60]))
    return re.compile(b"".join(b"." if part == "??" else re.escape(bytes.fromhex(part)) for part in parts), re.S)


def _marker_ok(marker: Dict[str, Any], data: bytes, sections: Tuple[str, ...]) -> bool:
    if marker.get("section") and marker["section"] not in sections:
        return False
    if marker.get("ascii") and marker["ascii"].encode("latin-1") not in data:
        return False
    if marker.get("hex"):
        need, count = int(marker.get("count", 1)), 0
        for _match in _pattern(marker["hex"]).finditer(data):
            count += 1
            if count >= need:
                break
        if count < need:
            return False
    return any(marker.get(key) for key in ("section", "ascii", "hex"))


def _sections(data: bytes) -> Tuple[str, ...]:
    import pefile

    try:
        return tuple(s.Name.rstrip(b"\0").decode("latin-1") for s in pefile.PE(data=data[:4096], fast_load=True).sections)
    except Exception:
        return ()


def match(sample: Path, hashes: Dict[str, Any], rule_hits: Iterable[Any] = (), layers_summary: Optional[Dict[str, Any]] = None,
          fingerprint_matches: Iterable[Any] = (), families: Optional[Path] = None) -> Tuple[List[Candidate], List[str]]:
    """Candidates, strongest first, and notes about packs that could not be used."""
    packs, notes = load_packs(families), []
    found: Dict[str, Candidate] = {}

    def candidate(family: str) -> Candidate:
        return found.setdefault(family, Candidate(family))

    def owner(hit: Any) -> Optional[str]:
        rule = hit if isinstance(hit, str) else _get(hit, "rule")
        for name, pack in packs.items():
            if rule and rule in pack["rules"]:
                return name
        family = None if isinstance(hit, str) else _get(hit, "family")
        return family if isinstance(family, str) and family in packs else None

    for hit in rule_hits or ():
        name = owner(hit)
        if name:
            candidate(name).add("rule", "rule {0}".format(hit if isinstance(hit, str) else _get(hit, "rule")))
    layers_summary = layers_summary if isinstance(layers_summary, dict) else {}
    payload_files = [str(item.get("file")) for item in layers_summary.get("final_payloads", []) or []
                     if isinstance(item, dict) and item.get("file")]
    for hit in layers_summary.get("rule_hits", []) or []:
        name = owner(hit)
        if name:
            candidate(name).add("layer_rule", "rule {0} on an extracted layer".format(hit if isinstance(hit, str) else _get(hit, "rule")))
            candidate(name).layers = payload_files
    for hit in fingerprint_matches or ():
        name = _get(hit, "family")
        if name in packs:
            candidate(name).add("fingerprint", "code fingerprint", str(_get(hit, "tier") or ""))

    sha, body = str(hashes.get("sha256") or "").lower(), str(hashes.get("sha256_no_overlay") or "").lower()
    imphash, fuzzy = str(hashes.get("imphash") or "").lower(), str(hashes.get("tlsh") or "")
    data: Optional[bytes] = None
    sections: Tuple[str, ...] = ()
    for name, pack in packs.items():
        if pack["error"]:
            notes.append("pack {0}: {1}".format(name, pack["error"]))
        try:
            for tier in pack["features"].get("tiers", []):
                label = str(tier.get("tier", ""))
                if sha and sha in tier.get("sha256", ()):
                    candidate(name).add("sha256", "known sample ({0})".format(label), label)
                if body and body in tier.get("sha256_no_overlay", ()):
                    candidate(name).add("body", "same PE body without overlay ({0})".format(label), label)
                if imphash and imphash in tier.get("imphash", ()):
                    candidate(name).add("imphash", "imphash ({0})".format(label), label)
                distance = _tlsh_distance(fuzzy, tier.get("tlsh", ()))
                if distance is not None and distance <= int(tier.get("tlsh_max_distance", 40)):
                    candidate(name).add("tlsh", "TLSH distance {0} ({1})".format(distance, label), label)
                if tier.get("markers"):
                    if data is None:
                        with open(sample, "rb") as handle:
                            data = handle.read(MAX_MARKER_BYTES)
                        sections = _sections(data)
                    if all(_marker_ok(item, data, sections) for item in tier["markers"]):
                        candidate(name).add("marker", "structure: {0} ({1})".format(
                            ", ".join(str(item.get("name", "marker")) for item in tier["markers"]), label), label)
        except (TypeError, ValueError, AttributeError) as exc:
            notes.append("pack {0}: bad features.json entry: {1}".format(name, str(exc)[:120]))
    return sorted(found.values(), key=lambda item: (-item.score, -len(item.matched_by), item.family)), notes


def _tlsh_distance(value: str, known: Iterable[str]) -> Optional[int]:
    if not value or not known:
        return None
    try:
        import tlsh
    except ImportError:
        return None
    distances = []
    for item in known:
        try:
            distances.append(tlsh.diff(value, item))
        except ValueError:
            continue
    return min(distances) if distances else None


def _writable_rmtree(folder: Path) -> None:
    def retry(function: Any, path: str, _info: Any) -> None:
        os.chmod(path, stat.S_IWRITE)
        function(path)

    if folder.is_dir() and not folder.is_symlink():
        shutil.rmtree(folder, onerror=retry)


def _used(folder: Path) -> int:
    total = 0
    for item in folder.rglob("*"):
        try:
            total += item.lstat().st_size
        except OSError:
            continue
    return total


def run_extractor(folder: Path, sample: Path, target: Path, timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """{status, result, payloads, notes}; status: ok, not_this_family, no_extractor, timeout, too_large, bad_output, error."""
    script = folder / "extract_config.py"
    if not script.is_file() or script.is_symlink() or script.resolve().parent != folder.resolve():
        return {"status": "no_extractor", "result": {}, "payloads": [], "notes": []}
    # extracted code stays inside the case folder, never in %TEMP%
    target.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="_work_", dir=str(target.parent)))
    try:
        out = work / "out"
        out.mkdir()
        environment = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "PATH", "NUMBER_OF_PROCESSORS") if key in os.environ}
        environment.update({"TEMP": str(work), "TMP": str(work)})
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        process = subprocess.Popen([sys.executable, "-I", "-B", str(script), "--sample", str(Path(sample).resolve()), "--out", str(out)],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   cwd=str(work), env=environment, creationflags=flags)
        deadline, status = time.monotonic() + max(0.1, timeout), ""
        while process.poll() is None:
            if time.monotonic() > deadline:
                status = "timeout"
            elif _used(work) > MAX_TOTAL:
                status = "too_large"
            if status:
                process.kill()
                process.wait(10)
                break
            try:
                process.wait(0.1)
            except subprocess.TimeoutExpired:
                pass
        if status:
            return {"status": status, "result": {}, "payloads": [], "notes": ["extractor stopped: {0}".format(status)]}
        return _collect(out, target, process.returncode)
    finally:
        try:
            _writable_rmtree(work)
        except OSError:
            pass  # a scanner may still hold a file; the next run uses a new folder


def _collect(out: Path, target: Path, code: int) -> Dict[str, Any]:
    """Check the extractor's folder and copy what passes into the case."""
    source = out / "config.json"
    if not source.is_file() or source.is_symlink():
        return {"status": "error", "result": {}, "payloads": [], "notes": ["extractor wrote no config.json (exit code {0})".format(code)]}
    if source.stat().st_size > MAX_JSON:
        return {"status": "too_large", "result": {}, "payloads": [], "notes": ["config.json is over {0} bytes".format(MAX_JSON)]}
    try:
        result = json.loads(source.read_text(encoding="utf-8"))
        if not isinstance(result, dict) or not isinstance(result.get("config", {}), dict):
            raise ValueError("not an object")
    except (ValueError, RecursionError) as exc:
        return {"status": "bad_output", "result": {}, "payloads": [], "notes": ["config.json is not valid: {0}".format(str(exc)[:120])]}
    notes = [str(item)[:400] for item in result.get("notes", [])[:50]] if isinstance(result.get("notes"), list) else []
    if code == NOT_THIS_FAMILY:
        return {"status": "not_this_family", "result": {}, "payloads": [], "notes": notes}
    if code != 0:
        return {"status": "error", "result": {}, "payloads": [], "notes": notes or ["extractor exit code {0}".format(code)]}
    _writable_rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    payloads, total = [], 0
    listed = result.get("payloads") if isinstance(result.get("payloads"), list) else []
    for item in listed[:MAX_PAYLOADS]:
        name = item.get("file") if isinstance(item, dict) else None
        if not isinstance(name, str) or not _FILE.fullmatch(name) or name.lower() == "config.json":
            notes.append("payload skipped: unsafe file name")
            continue
        path = out / name
        claimed = str(item.get("sha256", "")).lower()
        if not path.exists() and re.fullmatch(r"[0-9a-f]{64}", claimed):
            notes.append("payload {0} is gone from the output folder, probably removed by the host antivirus; the extractor reported "
                         "SHA-256 {1}".format(name, claimed))
            continue
        if not path.is_file() or path.is_symlink() or path.resolve().parent != out.resolve():
            notes.append("payload {0} skipped: not a plain file in the output folder".format(name))
            continue
        size = path.stat().st_size
        if size > MAX_PAYLOAD or total + size > MAX_TOTAL:
            notes.append("payload {0} skipped: too large".format(name))
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            notes.append("payload {0} could not be read, probably blocked by the host antivirus ({1}); the extractor reported "
                         "SHA-256 {2}".format(name, exc.strerror or type(exc).__name__, claimed or "-"))
            continue
        # neutral extension: an extracted program must not start from a double click
        final = target / (name if name.lower().endswith((".bin", ".json", ".txt")) else name + ".bin")
        try:
            final.write_bytes(data)
            final.chmod(stat.S_IREAD)
        except OSError as exc:
            notes.append("payload {0} could not be stored ({1}); SHA-256 {2}".format(
                name, exc.strerror or type(exc).__name__, hashlib.sha256(data).hexdigest()))
            continue
        total += size
        payloads.append({"file": "family/{0}/{1}".format(target.name, final.name), "sha256": hashlib.sha256(data).hexdigest(), "size": size,
                         "kind": str(item.get("kind", ""))[:40], "via": str(item.get("via", ""))[:200]})
    result["payloads"], result["notes"] = payloads, notes
    (target / "config.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"status": "ok", "result": result, "payloads": payloads, "notes": notes}


def run(config: Dict[str, Any], sample: Path, case: Path, hashes: Dict[str, Any], rule_hits: Iterable[Any] = (),
        layers_summary: Optional[Dict[str, Any]] = None, fingerprint_matches: Iterable[Any] = (),
        families: Optional[Path] = None) -> Dict[str, Any]:
    """Route one sample. Returns {family, kind, variant, matched_by, confidence, config, payloads, notes, extractor, seconds}
    and writes it to ``case\\family\\family.json``. ``family`` is "" when no pack matches."""
    started = time.monotonic()
    empty = {"family": "", "kind": "", "variant": "", "matched_by": [], "confidence": "", "config": {}, "payloads": [], "notes": [],
             "extractor": "", "seconds": 0.0}
    settings = config.get("families", {}) if isinstance(config.get("families"), dict) else {}
    if settings.get("enabled", True) is False:
        return dict(empty, notes=["family packs are off (config families.enabled = false)"])
    timeout = float(settings.get("timeout_seconds", DEFAULT_TIMEOUT))
    root = families or FAMILIES
    candidates, notes = match(Path(sample), hashes, rule_hits, layers_summary, fingerprint_matches, root)
    chosen: Optional[Dict[str, Any]] = None
    for item in candidates[:MAX_CANDIDATES]:
        folder = pack_folder(item.family, root)
        if folder is None:
            continue
        features = load_packs(root)[item.family]["features"]
        attempts: List[Tuple[Path, str]] = [(Path(sample), "")]
        for name in item.layers[:4]:
            layer = Path(case) / "layers" / name
            if _FILE.fullmatch(name) and layer.is_file() and not layer.is_symlink():
                attempts.append((layer, name))
        outcome: Dict[str, Any] = {}
        for path, label in attempts:
            outcome = run_extractor(folder, path, Path(case) / "family" / item.family, timeout)
            if outcome["status"] == "ok":
                if label:
                    outcome["notes"].append("config read from extracted layer {0}".format(label))
                break
        extracted = outcome["status"] == "ok"
        if not extracted and item.score < STRONG:
            notes.append("{0}: weak match ({1}) not confirmed: {2}".format(item.family, "; ".join(item.matched_by), outcome["status"]))
            continue
        result = outcome["result"]
        chosen = dict(empty, family=item.family, kind=str(features.get("kind", "family")),
                      variant=str(result.get("stage") or item.tier)[:60], matched_by=item.matched_by,
                      confidence="confirmed" if extracted else "likely", config=result.get("config", {}),
                      complete=bool(result.get("complete")), payloads=outcome["payloads"], notes=notes + outcome["notes"],
                      extractor=outcome["status"])
        break
    final = chosen or dict(empty, notes=notes)
    final["seconds"] = round(time.monotonic() - started, 2)
    if final["family"] or notes:
        folder = Path(case) / "family"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "family.json").write_text(json.dumps(final, indent=2, ensure_ascii=False), encoding="utf-8")
    return final


def indicators(result: Dict[str, Any]) -> List[Dict[str, str]]:
    """Flat IOC list for the report: {type, value}. `[CONFIRMED]` evidence: decoded from the file by the extractor."""
    config, out = result.get("config", {}), []
    for key, kind in (("c2", "c2"), ("urls", "url"), ("domains", "domain"), ("mutexes", "mutex"), ("user_agent", "user_agent"),
                      ("driver_files", "file_name"), ("payload_file", "file_name"), ("registry", "registry"), ("commands", "command")):
        values = config.get(key, [])
        for value in [values] if isinstance(values, str) else values if isinstance(values, list) else []:
            if isinstance(value, str) and value and {"type": kind, "value": value} not in out:
                out.append({"type": kind, "value": value[:1000]})
    return out[:500]