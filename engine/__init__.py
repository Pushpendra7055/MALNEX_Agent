"""malnex engine: deterministic local analysis (design.md)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "engine" / "vendor"
if str(VENDOR) not in sys.path:
    sys.path.insert(0, str(VENDOR))

__version__ = "0.3.0"
NAME = "MALNEX_Agent"
TAGLINE = "Autonomous Malware Research"
