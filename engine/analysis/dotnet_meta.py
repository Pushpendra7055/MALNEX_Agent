"""Static .NET metadata reader: the vendored plugin module is the single implementation.

    python -I engine\\analysis\\dotnet_meta.py <file> [--json]

Kept as a shim so earlier commands keep working; see
engine\\vendor\\ida_ai_malware_analyst_plugin\\analysis\\dotnet_meta.py.
"""

import sys
from pathlib import Path

_VENDOR = Path(__file__).resolve().parents[1] / "vendor"
if str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))

from ida_ai_malware_analyst_plugin.analysis.dotnet_meta import *  # noqa: E402,F401,F403
from ida_ai_malware_analyst_plugin.analysis.dotnet_meta import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv))
