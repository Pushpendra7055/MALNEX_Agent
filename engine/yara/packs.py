"""Save a rule into a family pack, only after the acceptance check (design §8). Nothing else writes rules.yar."""

from __future__ import annotations

import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from engine import ROOT
from engine.yara import verify

_FAMILY = re.compile(r"[a-z0-9][a-z0-9_-]{1,40}")


def with_meta(text: str, key: str, value: str) -> str:
    """Add ``key = "value"`` to the first rule's metadata (kept when it is already there)."""
    if re.search(r"^\s*{0}\s*=".format(re.escape(key)), text, re.M):
        return text
    return re.sub(r"^(\s*)meta\s*:[ \t]*$", lambda m: m.group(0) + '\n{0}    {1} = "{2}"'.format(
        m.group(1).replace("\n", ""), key, value), text, count=1, flags=re.M)


def promote(config: Dict[str, Any], text: str, family: str, tier: str, samples: Sequence[str] = (), note: str = "",
            approve_new: bool = False, families: Optional[Path] = None, cases: Optional[Path] = None,
            corpus: bool = True) -> Tuple[bool, List[Dict[str, Any]], str]:
    """(saved, checks, message). ``samples``: SHA-256 values to add to samples.txt under ``tier``.

    A new pack needs ``approve_new`` (the analyst's decision, design §5). The whole resulting rules.yar is
    checked, not just the new rule, and the previous file is kept as ``rules.yar.<timestamp>.bak``.
    """
    families = families or ROOT / "families"
    if not _FAMILY.fullmatch(family):
        return False, [], "invalid family name"
    if not re.fullmatch(r"[a-z0-9_]{2,24}", tier):
        return False, [], "invalid tier name"
    folder = families / family
    if not folder.is_dir() and not approve_new:
        return False, [], "family {0!r} is new: creating a pack needs the analyst's approval (--approve-new)".format(family)
    samples = [item.lower() for item in samples]
    if any(not re.fullmatch(r"[0-9a-f]{64}", item) for item in samples):
        return False, [], "samples must be SHA-256 values"
    target = folder / "rules.yar"
    previous = target.read_text(encoding="utf-8-sig") if target.is_file() else ""
    new_text = with_meta(text, "tier", tier)
    if len(verify.rule_names(new_text)) != 1:
        return False, [], "exactly one rule per promotion"
    combined = previous.rstrip() + "\n\n" + new_text.strip() + "\n" if previous else new_text.strip() + "\n"
    known = {sha for _t, sha, _n in verify.pack_samples(folder)}
    added = [(tier, sha, note) for sha in samples if sha not in known]
    checks = [item.to_dict() for item in verify.check_text(
        config, combined, folder, replacing=[target], cases=cases, corpus=corpus, extra_samples=added)]
    if not all(item["accepted"] for item in checks):
        return False, checks, "not saved: the acceptance check failed"
    folder.mkdir(parents=True, exist_ok=True)
    if previous:
        shutil.copyfile(target, folder / "rules.yar.{0}.bak".format(time.strftime("%Y%m%d%H%M%S")))
    _replace(target, combined)
    if added:
        listing = folder / "samples.txt"
        old = listing.read_text(encoding="utf-8-sig").rstrip() + "\n" if listing.is_file() else "# tier sha256 note\n"
        _replace(listing, old + "".join("{0:<7} {1} {2}\n".format(t, s, n).rstrip(" ") for t, s, n in added))
    return True, checks, "saved to {0}".format(target)


def _replace(path: Path, text: str) -> None:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(path.parent), delete=False, suffix=".tmp") as handle:
        handle.write(text)
    Path(handle.name).replace(path)