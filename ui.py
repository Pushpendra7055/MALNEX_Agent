"""malnex ui: local browser front end for the static triage (127.0.0.1 only). Nothing is executed.

    python -I ui.py [--port N] [--workers N] [--timeout SECONDS] [--no-browser]
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import batch  # noqa: E402
from engine.ui import server  # noqa: E402


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="malnex ui: triage samples from the browser (static only)")
    parser.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: a free one)")
    parser.add_argument("--workers", type=int, default=0, help="samples at a time (default: what CPU and RAM allow)")
    parser.add_argument("--timeout", type=float, default=batch.DEFAULT_TIMEOUT, help="seconds per sample")
    parser.add_argument("--no-browser", action="store_true", help="only print the link")
    args = parser.parse_args()
    return server.serve(args.port, args.workers or None, args.timeout, not args.no_browser)


if __name__ == "__main__":
    sys.exit(main())
