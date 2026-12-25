"""Keep the agent hosts in step.   malnex agents [sync|check|mcp]

* ``sync``: ``.agents\\skills`` (read by Codex CLI and Gemini CLI) is the source; ``.claude\\skills`` (Claude Code) is its copy.
* ``check``: differences between the two, and which agent CLIs are signed in.
* ``mcp``: copies the Ghidra MCP entry of ``.mcp.json`` (Claude Code) to ``.codex\\config.toml`` and ``.gemini\\settings.json``.

All three files with an MCP entry hold this PC's paths: git and ``malnex package`` leave them out.
"""

from __future__ import annotations

import argparse
import filecmp
import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent.parent
SOURCE = ROOT / ".agents" / "skills"
COPIES = (ROOT / ".claude" / "skills",)
SERVER = "ghidra_headless_mcp"


def differences() -> List[str]:
    found: List[str] = []
    for copy in COPIES:
        def walk(compare: filecmp.dircmp, base: Path) -> None:
            found.extend(str(base / name) + " (only in .agents)" for name in compare.left_only)
            found.extend(str(base / name) + " (only in the copy)" for name in compare.right_only)
            found.extend(str(base / name) + " (changed)" for name in compare.diff_files)
            for name, inner in compare.subdirs.items():
                walk(inner, base / name)
        if not copy.is_dir():
            found.append("{0} is missing".format(copy.relative_to(ROOT)))
            continue
        walk(filecmp.dircmp(str(SOURCE), str(copy), ignore=["__pycache__"]), Path(copy.relative_to(ROOT)))
    return found


def sync() -> List[str]:
    """Mirror ``.agents\\skills`` into every copy; returns what changed."""
    changed = differences()
    for copy in COPIES:
        if copy.is_dir():
            shutil.rmtree(copy)
        shutil.copytree(SOURCE, copy, ignore=shutil.ignore_patterns("__pycache__"))
    return changed


def _toml_string(value: str) -> str:
    return "'{0}'".format(value) if "'" not in value and "\n" not in value else json.dumps(value)


def write_mcp(server: Dict[str, Any]) -> List[Path]:
    """The Ghidra MCP server for all three agents (``server``: command, args, cwd, env)."""
    written: List[Path] = []
    claude = ROOT / ".mcp.json"
    config = json.loads(claude.read_text(encoding="utf-8-sig")) if claude.is_file() else {}
    config.setdefault("mcpServers", {})[SERVER] = server
    claude.write_text(json.dumps(config, indent=2), encoding="utf-8")
    written.append(claude)

    gemini = ROOT / ".gemini" / "settings.json"
    gemini.parent.mkdir(exist_ok=True)
    config = json.loads(gemini.read_text(encoding="utf-8-sig")) if gemini.is_file() else {}
    config.setdefault("mcpServers", {})[SERVER] = {key: value for key, value in server.items() if value}
    gemini.write_text(json.dumps(config, indent=2), encoding="utf-8")
    written.append(gemini)

    codex = ROOT / ".codex" / "config.toml"
    codex.parent.mkdir(exist_ok=True)
    kept = codex.read_text(encoding="utf-8") if codex.is_file() else ""
    marker = "[mcp_servers.{0}]".format(SERVER)
    if marker in kept:   # drop the old entry (it runs to the next table)
        head, _sep, tail = kept.partition(marker)
        rest = tail.split("\n[", 1)
        kept = head + ("[" + rest[1] if len(rest) > 1 else "")
    lines = [marker, "command = " + _toml_string(server["command"]),
             "args = [" + ", ".join(_toml_string(str(item)) for item in server.get("args") or ()) + "]"]
    if server.get("cwd"):
        lines.append("cwd = " + _toml_string(server["cwd"]))
    env = {key: value for key, value in (server.get("env") or {}).items() if value}
    if env:
        lines.append("env = { " + ", ".join("{0} = {1}".format(key, _toml_string(value)) for key, value in env.items()) + " }")
    codex.write_text(kept.rstrip() + ("\n\n" if kept.strip() else "") + "\n".join(lines) + "\n", encoding="utf-8")
    written.append(codex)
    return written


def main() -> int:
    parser = argparse.ArgumentParser(prog="malnex agents", description=__doc__.splitlines()[0])
    parser.add_argument("action", nargs="?", default="check", choices=("sync", "check", "mcp"))
    options = parser.parse_args()
    if options.action == "sync":
        changed = sync()
        print("skills copied to .claude\\skills" + (": " + "; ".join(changed) if changed else " (already the same)"))
        return 0
    if options.action == "mcp":
        source = ROOT / ".mcp.json"
        server = (json.loads(source.read_text(encoding="utf-8-sig")).get("mcpServers") or {}).get(SERVER) if source.is_file() else None
        if not server:
            print("no {0} entry in .mcp.json: run setup.bat --mcp-dir <folder>".format(SERVER))
            return 1
        for path in write_mcp(server):
            print("wrote " + str(path.relative_to(ROOT)))
        return 0
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "engine" / "vendor"))
    from engine.ai import agent_clis

    found = differences()
    print("skills: " + ("in step" if not found else "differ - run malnex agents sync: " + "; ".join(found)))
    for name, (label, _exe, how) in agent_clis.CLIS.items():
        state = agent_clis.status(name)
        print("{0:<12} {1}".format(label, ("signed in - " if state["signed_in"] else "not signed in - " if state["installed"] else "")
                                   + state["detail"] + ("" if state["signed_in"] or not state["installed"] else " (" + how + ")")))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
