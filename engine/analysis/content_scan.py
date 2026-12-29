"""Content signals over the decoded files of a case: wallet-address pools and the BIP39 wordlist in text layers
(peeled layers, recipe layers, .NET resources and their decoded forms), and geolocation / external-IP services
named in the file or its layers. Static: the files are only read and counted.

The findings go to the L3 verdict next to the layer-peel findings (``static`` in ``verdict.compute_verdict``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from ida_ai_malware_analyst_plugin.analysis import crypto_text
from ida_ai_malware_analyst_plugin.analysis.pe_static import StaticFinding

MAX_FILE_BYTES = crypto_text.MAX_TEXT_BYTES
MAX_TOTAL_BYTES = 96 * 1024 * 1024
MAX_FILES = 64
WALLET_POOL_WEIGHT = 30
BIP39_WEIGHT = 6
GEO_WEIGHT = 4
_FOLDERS = ("layers", "dotnet/resources", "dotnet/payloads", "dotnet/decoded", "dotnet/peeled")


def _files(case: Path) -> List[Path]:
    seen, output = set(), []
    for folder in _FOLDERS:
        root = case / folder
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.bin")):
            key = str(path).lower()
            if key not in seen and path.is_file():
                seen.add(key)
                output.append(path)
    return output[:MAX_FILES]


def _layer_indicators(case: Path) -> List[str]:
    try:
        tree = json.loads((case / "layers.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    values = [str(item.get("value", "")) for item in tree.get("indicators", []) or [] if isinstance(item, dict)]
    for layer in tree.get("layers", []) or []:
        values += [str(item.get("value", "")) for item in layer.get("indicators", []) or [] if isinstance(item, dict)]
    return values


def scan(case: Path, sample: Path, trusted: bool = False) -> Tuple[Tuple[StaticFinding, ...], List[str]]:
    """``(findings, lines)``. ``trusted`` (verified signature): the findings are informational (weight 0)."""
    case, sample = Path(case), Path(sample)
    best: Dict[str, Tuple[int, str, str]] = {}
    total = 0
    for path in _files(case):
        try:
            size = path.stat().st_size
            if size < 64 or size > MAX_FILE_BYTES or total + size > MAX_TOTAL_BYTES:
                continue
            data = path.read_bytes()
        except OSError:   # blocked by antivirus or gone: skip it
            continue
        total += size
        if data[:2] == b"MZ":
            continue
        for kind, count, description in crypto_text.classify_text(data):
            where = "{0}/{1}".format(path.parent.relative_to(case).as_posix(), path.name)
            if kind not in best or count > best[kind][0]:
                best[kind] = (count, description, where)
    findings: List[StaticFinding] = []
    lines: List[str] = []
    for kind, weight in (("wallet_pool", WALLET_POOL_WEIGHT), ("bip39_wordlist", BIP39_WEIGHT)):
        if kind in best:
            _count, description, where = best[kind]
            findings.append(StaticFinding(kind, description, 0 if trusted else weight, "decoded " + where))
            lines.append("{0} in {1}".format(description, where))
    hosts: List[str] = []
    try:
        hosts = crypto_text.geo_hosts_in_bytes(sample.read_bytes()[:64 * 1024 * 1024])
    except OSError:
        pass
    for host in crypto_text.geo_hosts_in_strings(_layer_indicators(case)):
        if host not in hosts:
            hosts.append(host)
    if hosts:
        description = "geolocation / external IP check: {0}".format(", ".join(hosts[:4]))
        findings.append(StaticFinding("geo_check", description, 0 if trusted else GEO_WEIGHT, "strings"))
        lines.append(description)
    return tuple(findings), lines


def apply(unpack: Any, case: Path, sample: Path, pe: Any) -> Any:
    """``unpack`` (a ``LocalUnpack``) with the content findings added; never raises."""
    from dataclasses import replace

    try:
        trusted = bool(getattr(pe, "signature_verified", False))
        findings, lines = scan(case, sample, trusted)
    except Exception as exc:  # the content scan never blocks the verdict
        return replace(unpack, lines=tuple(unpack.lines) + ("content scan failed: {0}".format(str(exc)[:120]),))
    if not findings:
        return unpack
    return replace(unpack, findings=tuple(unpack.findings) + findings, lines=tuple(unpack.lines) + tuple(lines))
