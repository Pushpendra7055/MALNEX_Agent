"""``familydb\\features.sqlite``: fingerprints of known family samples and of background code.

A sample is either a **family** sample (family + tier) or **background** (clean programs, or samples known to
be unrelated): a function that also occurs in the background or in another family is shared library code and
is ignored when matching. Labelling a background sample with a family later just replaces its entry.
"""

from __future__ import annotations

import array
import json
import sqlite3
import time
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from engine import ROOT
from engine.fingerprint.features import VERSION, Fingerprint

DB_PATH = ROOT / "familydb" / "features.sqlite"
BACKGROUND = "background"

# measurements behind these numbers: familydb\\README.md
FUNCTION_THRESHOLD = 0.70
SMALL_THRESHOLD = 0.85         # functions under SMALL_TOKENS: chance matches with clean code were all this small
SMALL_TOKENS = 40
MIN_MATCHED = 3
STRONG_MATCHED = 5
REPORT_SHARE = 0.10
STRONG_SHARE = 0.30
TLSH_CLOSE = 40

_SCHEMA = """
CREATE TABLE IF NOT EXISTS samples(sha256 TEXT PRIMARY KEY, family TEXT NOT NULL, tier TEXT NOT NULL, label TEXT, kind TEXT,
  body_sha256 TEXT, imphash TEXT, tlsh TEXT, added TEXT, version INTEGER);
CREATE TABLE IF NOT EXISTS functions(id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, address INTEGER, name TEXT, exact TEXT,
  tokens INTEGER, grams BLOB, wl TEXT, wl_hash TEXT, blocks INTEGER, edges INTEGER, loops INTEGER, constants TEXT, apis TEXT,
  weight REAL);
CREATE INDEX IF NOT EXISTS functions_sample ON functions(sha256);
"""


def _pack(grams: frozenset) -> bytes:
    return array.array("I", sorted(grams)).tobytes()


def _unpack(blob: bytes) -> frozenset:
    values = array.array("I")
    values.frombytes(blob)
    return frozenset(values)


def _jaccard(a: Any, b: Any) -> float:
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def similarity(a: Fingerprint, b: Fingerprint) -> float:
    """0..1. N-grams carry most of it; CFG shape and constants / APIs refine it when they say anything."""
    if a.exact == b.exact:
        return 1.0
    parts = [(0.7, _jaccard(a.grams, b.grams))]
    if min(a.blocks, b.blocks) >= 4:
        left, right = Counter(a.wl), Counter(b.wl)
        parts.append((0.15, sum((left & right).values()) / float(sum((left | right).values()))))
    facts_a, facts_b = set(a.constants) | set(a.apis), set(b.constants) | set(b.apis)
    if facts_a or facts_b:
        parts.append((0.25, _jaccard(facts_a, facts_b)))
    return sum(weight * value for weight, value in parts) / sum(weight for weight, _v in parts)


def threshold_for(a: Fingerprint, b: Fingerprint) -> float:
    return SMALL_THRESHOLD if min(a.tokens, b.tokens) < SMALL_TOKENS else FUNCTION_THRESHOLD


@dataclass(frozen=True)
class Hit:
    query: Fingerprint
    known: Fingerprint
    sha256: str
    score: float


class Index:
    """Rare-gram lookup over a list of (sample, fingerprint)."""

    def __init__(self, items: Sequence[Tuple[str, Fingerprint]]) -> None:
        self.items = list(items)
        self.exact: Dict[str, List[int]] = defaultdict(list)
        self.grams: Dict[int, List[int]] = defaultdict(list)
        for number, (_sha, item) in enumerate(self.items):
            self.exact[item.exact].append(number)
            for gram in item.grams:
                self.grams[gram].append(number)

    def matching(self, query: Fingerprint) -> List[Tuple[int, float]]:
        return [(number, score) for number, score in self.search(query, FUNCTION_THRESHOLD)
                if score >= threshold_for(query, self.items[number][1])]

    def search(self, query: Fingerprint, threshold: float) -> List[Tuple[int, float]]:
        found = {number: 1.0 for number in self.exact.get(query.exact, ())}
        shared: Counter = Counter()
        for gram in query.grams:
            shared.update(self.grams.get(gram, ()))
        # n-grams weigh at least 0.7 / 1.1: below this overlap the threshold is out of reach
        floor = (threshold * 1.1 - 0.4) / 0.7
        for number, common in shared.items():
            if number in found:
                continue
            other = self.items[number][1]
            if common / float(len(query.grams) + len(other.grams) - common) < floor:
                continue
            value = similarity(query, other)
            if value >= threshold:
                found[number] = value
        return list(found.items())


class FeatureStore:
    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path or DB_PATH)

    def _open(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(self.path), timeout=30)
        connection.executescript(_SCHEMA)
        return connection

    def add_sample(self, sha256: str, family: str, tier: str, functions: Sequence[Fingerprint], *, label: str = "",
                   kind: str = "native", body_sha256: str = "", imphash: str = "", tlsh: str = "") -> int:
        with closing(self._open()) as db, db:
            db.execute("DELETE FROM functions WHERE sha256=?", (sha256,))
            db.execute("INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (sha256, family, tier, label, kind, body_sha256 or "", imphash or "", tlsh or "",
                        time.strftime("%Y-%m-%d"), VERSION))
            db.executemany(
                "INSERT INTO functions(sha256,address,name,exact,tokens,grams,wl,wl_hash,blocks,edges,loops,constants,apis,weight)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(sha256, item.address if item.address < 1 << 63 else item.address - (1 << 64), item.name, item.exact, item.tokens,
                  _pack(item.grams), json.dumps(item.wl), item.wl_hash, item.blocks, item.edges, item.loops,
                  json.dumps(["{0:x}".format(value) for value in sorted(item.constants)]), json.dumps(item.apis), item.weight)
                 for item in functions])
        return len(functions)

    def remove_sample(self, sha256: str) -> bool:
        with closing(self._open()) as db, db:
            db.execute("DELETE FROM functions WHERE sha256=?", (sha256,))
            return db.execute("DELETE FROM samples WHERE sha256=?", (sha256,)).rowcount > 0

    def samples(self) -> List[Dict[str, Any]]:
        if not self.path.is_file():
            return []
        with closing(self._open()) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(
                "SELECT s.*, (SELECT COUNT(*) FROM functions f WHERE f.sha256=s.sha256) AS functions FROM samples s "
                "ORDER BY family, tier, sha256")]

    def functions(self, kind: str = "native") -> List[Tuple[str, Fingerprint]]:
        if not self.path.is_file():
            return []
        with closing(self._open()) as db:
            rows = db.execute("SELECT f.sha256,address,name,exact,tokens,grams,wl,wl_hash,blocks,edges,loops,constants,apis,weight "
                              "FROM functions f JOIN samples s ON s.sha256=f.sha256 WHERE s.kind=? AND s.version=?",
                              (kind, VERSION)).fetchall()
        return [(row[0], Fingerprint(row[1] & 0xFFFFFFFFFFFFFFFF, row[2], row[4], row[4], row[3], _unpack(row[5]),
                                     tuple(json.loads(row[6])), row[7], row[8], row[9], row[10],
                                     frozenset(int(value, 16) for value in json.loads(row[11])), tuple(json.loads(row[12])), row[13]))
                for row in rows]

    def match(self, functions: Sequence[Fingerprint], kind: str = "native", exclude: Sequence[str] = ()) -> List[Dict[str, Any]]:
        """Families sharing author functions with ``functions``, best first. ``exclude``: sample hashes to
        ignore (the sample itself, for leave-one-out checks)."""
        skip = set(exclude)
        known = [entry for entry in self.functions(kind) if entry[0] not in skip]
        info = {item["sha256"]: item for item in self.samples()}
        if not known or not functions:
            return []
        index = Index(known)
        total = sum(item.weight for item in functions) or 1.0
        per_sample: Dict[str, List[Hit]] = defaultdict(list)
        shared = 0
        for query in functions:
            found = index.matching(query)
            families = {info[known[number][0]]["family"] for number, _score in found}
            if BACKGROUND in families or len(families) > 1:
                shared += 1                       # library code, or code two families have in common
                continue
            for number, score in found:
                sha, item = known[number]
                per_sample[sha].append(Hit(query, item, sha, score))
        output: Dict[str, Dict[str, Any]] = {}
        for sha, hits in per_sample.items():
            used_query, used_known, chosen = set(), set(), []
            for hit in sorted(hits, key=lambda entry: (-entry.score, -entry.query.weight)):
                if hit.query.address not in used_query and hit.known.address not in used_known:
                    used_query.add(hit.query.address)       # one to one: a repeated stub counts once
                    used_known.add(hit.known.address)
                    chosen.append(hit)
            reference = sum(item.weight for owner, item in known if owner == sha) or 1.0
            entry = {
                "family": info[sha]["family"], "tier": info[sha]["tier"], "sample": sha,
                "similarity": round(sum(hit.score * hit.query.weight for hit in chosen) / total, 3),
                "reference_share": round(sum(hit.score * hit.known.weight for hit in chosen) / reference, 3),
                "matched": len(chosen), "author_functions": len(functions), "shared_code_ignored": shared,
                "matched_functions": [{"address": "0x{0:X}".format(hit.query.address), "name": hit.query.name,
                                       "known": hit.known.name, "score": round(hit.score, 3), "tokens": hit.query.tokens}
                                      for hit in sorted(chosen, key=lambda entry: -entry.query.weight)[:25]]}
            best = output.get(entry["family"])
            if best is None or (entry["similarity"], entry["reference_share"]) > (best["similarity"], best["reference_share"]):
                output[entry["family"]] = entry
        return sorted(output.values(), key=lambda entry: -entry["similarity"])

    def file_matches(self, hashes: Dict[str, Any], exclude: Sequence[str] = ()) -> List[Dict[str, Any]]:
        """Whole-file lookups: same PE body (overlay ignored), same imphash, close TLSH."""
        output = []
        for item in self.samples():
            if item["family"] == BACKGROUND or item["sha256"] in exclude:
                continue
            reasons = []
            if item["sha256"] == hashes.get("sha256"):
                reasons.append("same file")
            elif item["body_sha256"] and item["body_sha256"] == hashes.get("sha256_no_overlay"):
                reasons.append("same PE body, different overlay")
            if item["imphash"] and item["kind"] == "native" and item["imphash"] == hashes.get("imphash"):
                reasons.append("same imphash")
            distance = tlsh_distance(item["tlsh"], hashes.get("tlsh"))
            if distance is not None and distance <= TLSH_CLOSE:
                reasons.append("TLSH distance {0}".format(distance))
            if reasons:
                output.append({"family": item["family"], "tier": item["tier"], "sample": item["sha256"], "reasons": reasons,
                               "tlsh_distance": distance})
        return output


def tlsh_distance(left: Optional[str], right: Optional[str]) -> Optional[int]:
    if not left or not right:
        return None
    try:
        import tlsh

        return int(tlsh.diff(left, right))
    except (ImportError, ValueError):
        return None
