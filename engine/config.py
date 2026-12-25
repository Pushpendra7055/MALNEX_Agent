"""Pipeline configuration: the defaults in config\\pipeline.example.json, with config\\pipeline.json (this PC) on top.

``pipeline.json`` only needs the settings that differ. Tool paths are resolved for this PC by ``engine.toolpaths``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from engine import ROOT, toolpaths

DEFAULTS = "pipeline.example.json"
LOCAL = "pipeline.json"


def merge(base: Dict[str, Any], over: Dict[str, Any]) -> Dict[str, Any]:
    """``over`` wins; nested objects are merged, lists and values are replaced."""
    result = dict(base)
    for key, value in over.items():
        result[key] = merge(result[key], value) if isinstance(value, dict) and isinstance(result.get(key), dict) else value
    return result


def read_raw(folder: Path = ROOT / "config") -> Dict[str, Any]:
    """Defaults + local settings, paths as written."""
    config: Dict[str, Any] = {}
    for name in (DEFAULTS, LOCAL):
        path = Path(folder) / name
        if not path.is_file():
            continue
        try:
            value = json.loads(path.read_text(encoding="utf-8-sig"))
        except ValueError as exc:
            raise ValueError("{0} is not valid JSON: {1}".format(path, exc)) from None
        config = merge(config, value)
        config["_source"] = str(path)
    if not config:
        raise FileNotFoundError("config\\pipeline.example.json (or pipeline.json) is missing")
    return config


def load_config() -> Dict[str, Any]:
    return toolpaths.resolve(read_raw())


def tool(config: Dict[str, Any], name: str) -> str:
    return str(config.get("tools", {}).get(name, "") or "")
