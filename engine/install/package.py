"""Make the small zip to copy to another PC.   malnex package [--out FILE] [--with-user-rules]

Only the listed files go in: no cases, samples, reports, downloaded tools or settings of this PC. The zip is refused when
a file still names a user folder of this PC.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import zipfile
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from engine import __version__  # noqa: E402

FOLDERS = ("engine", "families", "familydb", "ghidra_scripts", "profiles", "tools", "bin", ".agents/skills", ".claude/skills", ".claude/agents")
FILES = ("config/pipeline.example.json", "rules/README.md", "rules/disabled.txt", ".gitignore")
SKIP_FOLDERS = {"__pycache__", "obj", ".venv", "runtime", "cases", "reports", "inbox"}
SKIP_SUFFIXES = {".pyc", ".pdb", ".bak", ".new", ".part", ".log", ".sqlite-wal", ".sqlite-shm"}
ROOT_SUFFIXES = {".py", ".md", ".bat", ".ps1", ".txt"}
LOCAL_ONLY = {"claude.local.md", "agents.local.md"}
LOCAL_PATH = re.compile(rb"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)([^\\/\"'<>|%\s\x00]{2,40})", re.I)
#: generic names used in examples and synthetic test data
NEUTRAL = {b"public", b"user", b"analyst", b"name", b"default", b"admin", b"x", b"me", b"test", b"victim"}


def files(with_user_rules: bool = False) -> List[Path]:
    found = [path for path in ROOT.iterdir() if path.is_file() and path.suffix.lower() in ROOT_SUFFIXES
             and path.name.lower() not in LOCAL_ONLY]
    for folder in FOLDERS:
        for base, folders, names in os.walk(ROOT / folder):
            folders[:] = [name for name in folders if name not in SKIP_FOLDERS]
            found += [Path(base) / name for name in names if Path(name).suffix.lower() not in SKIP_SUFFIXES]
    found += [ROOT / name for name in FILES if (ROOT / name).is_file()]
    if with_user_rules and (ROOT / "rules" / "user_rules.yar").is_file():
        found.append(ROOT / "rules" / "user_rules.yar")
    return sorted(set(found))


def local_paths(path: Path) -> List[str]:
    """User folders named in the file, in ASCII or UTF-16 text."""
    data = path.read_bytes()
    names = {match for text in (data, data.replace(b"\0", b"")) for match in LOCAL_PATH.findall(text)}
    this_pc = {os.environ.get("USERNAME", "").lower().encode(), Path.home().name.lower().encode()} - {b""}
    return sorted(name.decode("latin-1") for name in names if name.lower() in this_pc or
                  (name.lower() not in NEUTRAL and path.suffix.lower() in {".json", ".md", ".txt", ".ps1", ".bat", ".dll", ".exe"}
                   and "vendor" not in path.parts and "tests" not in path.parts and "families" not in path.parts))


def main() -> int:
    parser = argparse.ArgumentParser(prog="malnex package", description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "dist" / "MALNEX_Agent-{0}.zip".format(__version__))
    parser.add_argument("--with-user-rules", action="store_true", help="also pack rules\\user_rules.yar from this PC")
    options = parser.parse_args()
    chosen = files(options.with_user_rules)
    leaks = [(path.relative_to(ROOT), names) for path in chosen for names in [local_paths(path)] if names]
    if leaks:
        print("Not packed: these files name a user folder of a PC:")
        for path, names in leaks:
            print("  {0}: {1}".format(path, ", ".join(names)))
        return 1
    options.out.parent.mkdir(parents=True, exist_ok=True)
    partial = options.out.with_suffix(".zip.part")
    with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in chosen:
            archive.write(path, "malnex/" + path.relative_to(ROOT).as_posix())
    os.replace(partial, options.out)
    print("{0}: {1} files, {2:.1f} MB".format(options.out, len(chosen), options.out.stat().st_size / 1e6))
    print("On the other PC: unzip to a short path such as C:\\malnex and run setup.bat")
    return 0


if __name__ == "__main__":
    sys.exit(main())
