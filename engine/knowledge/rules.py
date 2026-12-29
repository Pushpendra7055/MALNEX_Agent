"""Learned detection rules (data, no code), matched against a case folder before the L3 verdict.

Rule file ``knowledge\\rules\\<id>.json``::

    {"id": "png-hex-shellcode-loader", "status": "pending|active|retired", "title": "...",
     "scope": "native|dotnet|any",
     "match": {
        "strings":  {"all": [...], "any": [...], "min_any": 1, "regex": [...]},      sample bytes + layers + decoded text
        "imports":  {"all": [...], "any": [...], "min_any": 1},                       PE import names
        "dotnet":   {"calls_all": [...], "calls_any": [...], "min_calls_any": 1,       member refs ("Type::Method", suffix)
                     "strings_any": [...], "min_strings_any": 1},                     #US strings / decoded strings
        "api_chain": {"groups": [["CreateFileW","ReadFile"], ["VirtualProtect"]], "depth": 2,
                      "strings_any": ["*.png"]}                                       one function + callees (Ghidra)
     },
     "finding": {"category": "file_payload_exec", "weight": 15, "description": "..."},
     "subtype": "Shellcode loader", "next_step": "...",
     "provenance": {"cases": [sha256...], "author": "ai:claude-code|analyst", "evidence": [...], "created": "YYYY-MM-DD"},
     "verified": {"date": "...", "own_hits": n, "own_total": n, "benign_checked": n, "benign_hits": [...]}}

Every block given under ``match`` must hit (AND); inside a block ``all`` must all be present and ``any`` at least
``min_any``. Strings are compared case-insensitively, as ASCII and UTF-16LE.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engine import knowledge

MAX_SCAN = 64 << 20
WEIGHT_CAP = 30


class CaseView:
    """What a rule can look at in one case folder (read lazily, nothing executed)."""

    def __init__(self, case: Path, data: Optional[bytes] = None, raw: Optional[Path] = None) -> None:
        self.case = Path(case)
        self._data = data
        self._raw = raw
        self._blob: Optional[bytes] = None
        self._imports: Optional[set] = None
        self._dotnet: Optional[Dict[str, Any]] = None
        self._graph: Any = None

    @property
    def data(self) -> bytes:
        if self._data is None:
            try:
                self._data = (self.case / "sample.bin").read_bytes()[:MAX_SCAN]
            except OSError:
                self._data = b""
        return self._data

    def blob(self) -> bytes:
        """Lower-cased sample + peeled layers + decoded texts (lang children, .NET decoded strings)."""
        if self._blob is None:
            parts = [self.data]
            for sub in ("layers", "lang/children", "dotnet/decoded", "learned"):
                base = self.case / sub
                if base.is_dir():
                    for item in sorted(base.iterdir())[:200]:
                        if item.is_file() and item.stat().st_size <= 16 << 20:
                            try:
                                parts.append(item.read_bytes())
                            except OSError:
                                pass
            dotnet = self.dotnet()
            parts.append("\n".join(dotnet.get("strings", ())).encode("utf-8", "replace"))
            self._blob = b"\n".join(parts)[:MAX_SCAN * 2].lower()
        return self._blob

    def has_string(self, text: str) -> bool:
        low = text.lower()
        blob = self.blob()
        return low.encode("utf-8", "replace") in blob or low.encode("utf-16-le") in blob

    def imports(self) -> set:
        if self._imports is None:
            self._imports = set()
            try:
                import pefile

                pe = pefile.PE(data=self.data, fast_load=True)
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()) or ():
                    for item in dll.imports:
                        if item.name:
                            self._imports.add(item.name.decode("ascii", "replace").lower())
            except Exception:
                pass
        return self._imports

    def dotnet(self) -> Dict[str, Any]:
        if self._dotnet is None:
            self._dotnet = {"calls": [], "strings": []}
            try:
                value = json.loads((self.case / "dotnet" / "dotnet.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return self._dotnet
            meta = value.get("metadata") or {}
            self._dotnet["calls"] = [str(item[0] if isinstance(item, list) else item).lower() for item in meta.get("calls") or ()]
            strings = [str(item) for item in meta.get("user_strings") or ()]
            strings += [str(item.get("value", "")) for item in value.get("decoded_strings") or () if isinstance(item, dict)]
            self._dotnet["strings"] = strings
        return self._dotnet

    def graph(self) -> Any:
        if self._graph is None:
            raw = self._raw or self.case / "ghidra_raw.json"
            self._graph = False
            try:
                from engine.analysis import code_patterns

                self._graph = code_patterns._Graph(json.loads(Path(raw).read_text(encoding="utf-8")), self.data)
            except (OSError, ValueError, ImportError):
                pass
        return self._graph


def _need(present: List[str], block: Dict[str, Any], all_key: str = "all", any_key: str = "any",
          min_key: str = "min_any") -> Tuple[bool, List[str]]:
    hits = list(present)
    wanted_all = [str(x).lower() for x in block.get(all_key) or ()]
    wanted_any = [str(x).lower() for x in block.get(any_key) or ()]
    seen = set(hits)
    if any(item not in seen for item in wanted_all):
        return False, []
    got = [item for item in wanted_any if item in seen]
    if wanted_any and len(got) < int(block.get(min_key) or 1):
        return False, []
    return True, wanted_all + got


def match(rule: Dict[str, Any], view: CaseView) -> Tuple[bool, List[str]]:
    """(hit, evidence) for one rule on one case."""
    spec = rule.get("match") or {}
    if not spec:
        return False, []
    evidence: List[str] = []
    if "strings" in spec:
        block = spec["strings"]
        texts = [str(x) for x in list(block.get("all") or ()) + list(block.get("any") or ())]
        present = [t.lower() for t in texts if view.has_string(t)]
        ok, got = _need(present, block)
        if ok:
            for pattern in block.get("regex") or ():
                try:
                    if not re.search(str(pattern).lower().encode("utf-8"), view.blob()):
                        ok = False
                        break
                    got.append("/{0}/".format(pattern))
                except re.error:
                    ok = False
                    break
        if not ok:
            return False, []
        evidence += ["string " + item for item in got]
    if "imports" in spec:
        block = spec["imports"]
        ok, got = _need(sorted(view.imports()), block)
        if not ok:
            return False, []
        evidence += ["import " + item for item in got]
    if "dotnet" in spec:
        block = spec["dotnet"]
        calls = view.dotnet()["calls"]
        if not calls:
            return False, []

        def called(name: str) -> bool:
            name = name.lower()
            return any(call == name or call.endswith(name) for call in calls)

        all_calls = [str(x) for x in block.get("calls_all") or ()]
        any_calls = [str(x) for x in block.get("calls_any") or ()]
        if not all(called(x) for x in all_calls):
            return False, []
        got_any = [x for x in any_calls if called(x)]
        if any_calls and len(got_any) < int(block.get("min_calls_any") or 1):
            return False, []
        strings = [s.lower() for s in view.dotnet()["strings"]]
        wanted = [str(x).lower() for x in block.get("strings_any") or ()]
        got_s = [w for w in wanted if any(w in s for s in strings)]
        if wanted and len(got_s) < int(block.get("min_strings_any") or 1):
            return False, []
        evidence += ["call " + x for x in all_calls + got_any] + ["string " + x for x in got_s]
    if "api_chain" in spec:
        block = spec["api_chain"]
        graph = view.graph()
        if not graph:
            return False, []
        groups = [{str(api) for api in group} for group in block.get("groups") or () if group]
        wanted = [str(x).lower() for x in block.get("strings_any") or ()]
        depth = max(0, min(3, int(block.get("depth", 2))))
        found = None
        for function in graph.functions:
            apis, texts, _seen = graph.closure(function["entry"], depth)
            if not all(apis & group for group in groups):
                continue
            if wanted and not any(w in t.lower() for w in wanted for t in texts):
                continue
            found = (function["entry"], sorted(set().union(*(apis & group for group in groups))) if groups else [])
            break
        if found is None:
            return False, []
        evidence.append("function 0x{0:X}: {1}".format(found[0], ", ".join(found[1][:8])))
    return True, evidence


def apply(case: Path, data: bytes, raw: Optional[Path], route: str) -> Tuple[List[Any], Dict[str, Any]]:
    """Static findings of the active rules that hit this case, and facts (hits, subtype, next step)."""
    from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

    view = CaseView(case, data, raw)
    findings: List[Any] = []
    hits: List[Dict[str, Any]] = []
    for _path, rule in knowledge.entries("rules"):
        scope = rule.get("scope", "any")
        if scope != "any" and scope != route:
            continue
        try:
            ok, evidence = match(rule, view)
        except Exception:
            continue
        if not ok:
            continue
        finding = rule.get("finding") or {}
        weight = max(0, min(WEIGHT_CAP, int(finding.get("weight", 10))))
        description = "{0} [learned rule {1}: {2}]".format(finding.get("description") or rule.get("title") or rule["id"],
                                                           rule["id"], "; ".join(evidence[:4]))
        findings.append(StaticFinding(str(finding.get("category") or "learned"), description, weight,
                                      next((e.split(" ", 2)[1].rstrip(":") for e in evidence if e.startswith("function ")), "")))
        hits.append({"id": rule["id"], "weight": weight, "evidence": evidence[:12], "subtype": rule.get("subtype", ""),
                     "next_step": rule.get("next_step", "")})
    facts: Dict[str, Any] = {}
    if hits:
        facts["rules"] = hits
        best = max(hits, key=lambda item: item["weight"])
        if best.get("subtype"):
            facts["subtype"] = best["subtype"]
        steps = [item["next_step"] for item in hits if item.get("next_step")]
        if steps:
            facts["next_step"] = steps[0]
    return findings, facts
