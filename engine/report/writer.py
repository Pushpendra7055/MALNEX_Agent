"""report.md, report.html, ioc.json and ioc.csv for one case.

All text from the sample is escaped and its URLs / IPs are defanged. The HTML has no script and loads nothing
(a Content-Security-Policy enforces it). A report the analyst has edited is never overwritten: the new one is
then written next to it as ``report.generated.md`` / ``.html``.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from engine import __version__
from engine.analysis import final_verdict
from engine.report import attack, iocs

Block = Tuple[str, Any]     # ("p", text) | ("list", [text]) | ("table", (head, rows))
Section = Tuple[str, List[Block]]
_COLOURS = {"MALWARE": "#b3261e", "PUP": "#a15c00", "CLEAN": "#1e6b3a", "INCONCLUSIVE": "#4a4a68"}
_STYLE = """
body{font:15px/1.5 "Segoe UI",Arial,sans-serif;max-width:1000px;margin:2em auto;padding:0 1em;color:#1c1c1e;background:#fff}
h1{font-size:1.5em}h2{font-size:1.15em;border-bottom:1px solid #d5d5da;padding-bottom:.2em;margin-top:1.8em}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #d5d5da;padding:.35em .6em;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#f3f3f6}.final{display:inline-block;color:#fff;padding:.3em .8em;border-radius:4px;font-weight:600}
@media (prefers-color-scheme:dark){body{background:#18181b;color:#e8e8ec}th{background:#26262b}th,td,h2{border-color:#3c3c44}}
"""


def _clean(value: Any, limit: int = 600) -> str:
    text = "".join(char if char.isprintable() else " " for char in iocs.defang_text(value))
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _kv(rows: Sequence[Tuple[str, Any]]) -> Block:
    return "table", (("", ""), [(key, value) for key, value in rows if value not in (None, "", [], {})])


def sections(case: Path, verdict: Dict[str, Any], facts: Dict[str, Any], overview: Dict[str, Any],
             indicators: List[Dict[str, str]]) -> List[Section]:
    out: List[Section] = []
    hashes = facts.get("hashes") or {}
    decided = "local engine" if verdict.get("decided_by") != "ai" else "local engine, raised by AI on validated evidence"
    out.append(("Verdict", [_kv([
        ("Final verdict", verdict["final"]), ("Engine class", verdict.get("classification")), ("Type", verdict.get("subtype")),
        ("Confidence", "{0}%".format(verdict.get("confidence", "?"))), ("Score", "{0}/100".format(verdict.get("score", "?"))),
        ("Decided by", decided), ("Reason", verdict.get("reason")), ("Next step", verdict.get("next_step"))])]
        + ([("p", "Why clean:"), ("list", list(verdict["justification"]))] if verdict.get("justification") else
           [("p", "What it does: " + str(verdict["functionality"]))] if isinstance(verdict.get("functionality"), str) and verdict["functionality"] else [])
        + ([("p", "Calls behind it (API: calling functions):"), ("list", list(verdict["functionality_detail"]))]
           if verdict.get("functionality_detail") else [])
        + ([("p", "Open points:"), ("list", list(verdict["warnings"]))] if verdict.get("warnings") else [])))
    out.append(("File", [_kv([
        ("SHA-256", hashes.get("sha256")), ("SHA-1", hashes.get("sha1")), ("MD5", hashes.get("md5")), ("Size", hashes.get("size")),
        ("Route", facts.get("route")), ("Language", verdict.get("language")), ("imphash", hashes.get("imphash")),
        ("Signature", _signature(facts.get("pe") or {})), ("Compiled", (facts.get("pe_extras") or {}).get("compile_time_utc"))])]))
    rows = [(_tag(text), "+{0}".format(weight), text) for weight, text in final_verdict.weights(verdict.get("evidence")) if weight > 0]
    rows += [("CONFIRMED", str(weight), "mitigating: " + text) for weight, text in final_verdict.weights(verdict.get("mitigating"))]
    out.append(("Evidence (local engine)", [("table", (("Tag", "Weight", "Finding"), rows))] if rows else [("p", "None.")]))
    if verdict.get("ai_findings"):
        out.append(("AI findings", [("table", (("Tag", "Behaviour", "Finding", "Evidence"), [
            (item.get("tag"), item.get("behaviour"), item.get("description"), "; ".join(item.get("evidence") or ())) for item in verdict["ai_findings"]]))]))
    if verdict.get("ai_directed_text"):
        out.append(("Text addressed to an AI", [("p", "The sample contains text written for an AI analyst. It was treated as data."),
                                                ("list", list(verdict["ai_directed_text"]))]))
    out += _layers(case, verdict, facts)
    dotnet = facts.get("dotnet") or {}
    if dotnet:
        blocks: List[Block] = [_kv([
            ("Assembly", dotnet.get("assembly")), ("Entry point", dotnet.get("entry_point")), ("Runtime", dotnet.get("runtime")),
            ("Code readable", "yes" if dotnet.get("code_visible") else "no: {0}".format(dotnet.get("hidden_reason") or "?")),
            ("Methods with IL", dotnet.get("methods_with_il")), ("Obfuscation", ", ".join(dotnet.get("obfuscation") or ()) or "none seen"),
            ("Decompiled C#", (dotnet.get("decompiled") or {}).get("file") if isinstance(dotnet.get("decompiled"), dict) else "")])]
        if dotnet.get("findings"):
            blocks.append(("table", (("Weight", "Finding", "Method"), [(item.get("weight"), item.get("description"), item.get("method")) for item in dotnet["findings"]])))
        if dotnet.get("payloads"):
            blocks.append(("table", (("Embedded executable", "How", "SHA-256"), [
                (item.get("assembly") or item.get("resource"), item.get("via"), item.get("sha256")) for item in dotnet["payloads"]])))
        out.append((".NET", blocks))
    config = iocs.family_config(case, verdict, facts)
    if verdict.get("family_rules") or config:
        blocks = [("table", (("Rule", "Family", "Matched in"), [
            (item.get("rule"), item.get("family"), "; ".join(item.get("functions") or ()) or item.get("source")) for item in verdict.get("family_rules") or ()]))]
        if config:
            blocks.append(("table", (("Configuration", "Value"), [(path, value) for path, value in iocs._leaves(config)][:80])))
        out.append(("Family", blocks))
    yara = verdict.get("yara") or iocs._json(case / "yara" / "yara.json")
    if yara and yara.get("status") != "skipped":
        out.append(("YARA draft rule", [_kv([("Rule", yara.get("rule")), ("Status", yara.get("status")), ("Check", yara.get("verification")),
                                             ("Quality", "; ".join(yara.get("quality") or ())), ("Weaknesses", "; ".join(yara.get("weaknesses") or ()))]),
                                        ("p", "A draft enters a family pack only after the acceptance check (yara_tool.py promote).")]))
    found = attack.techniques(verdict, overview)
    if found:
        out.append(("ATT&CK techniques", [("table", (("Technique", "Name", "Tag", "Evidence"), [
            (item["id"], item["name"], item["tag"], item["evidence"]) for item in found]))]))
    shown = indicators[:120]
    out.append(("Indicators", [("table", (("Kind", "Indicator (defanged)", "Tag", "Source"), [
        (item["kind"], item["defanged"], item["tag"], item["source"]) for item in shown]))]
        + ([("p", "{0} more in ioc.csv / ioc.json.".format(len(indicators) - len(shown)))] if len(indicators) > len(shown) else [])))
    out.append(("Notes", [("list", list(verdict.get("notes") or ())[:30] or ["None."]),
                          ("p", "Static analysis only: the sample was not executed. Tags: CONFIRMED = read from the file or a tool output; "
                                "INFERRED = follows from it; HYPOTHESIS = not proven; EMULATED / DYNAMIC = from a gated run.")]))
    return out


def _tag(text: str) -> str:
    """Evidence from a gated run keeps its own tag; everything else here was read from the file."""
    return next((name for name in ("EMULATED", "DYNAMIC") if "[{0}]".format(name) in text), "CONFIRMED")


def _signature(pe: Dict[str, Any]) -> str:
    if not pe:
        return ""
    if not pe.get("signed"):
        return "unsigned"
    return "{0} ({1})".format(pe.get("signer") or "signed", "verified by Windows" if pe.get("signature_verified") else "NOT verified")


def _layers(case: Path, verdict: Dict[str, Any], facts: Dict[str, Any]) -> List[Section]:
    layers = iocs._json(case / "layers.json")
    entries = [item for item in layers.get("layers") or () if item.get("depth")]
    blocks: List[Block] = []
    if entries:
        blocks.append(("table", (("Layer", "Parent", "How", "Kind", "Size", "SHA-256"), [
            (item.get("index"), item.get("parent"), item.get("method"), "{0} ({1})".format(item.get("kind"), item.get("detail")),
             item.get("size"), item.get("sha256")) for item in entries[:60]])))
    keys = layers.get("recovered_keys") or ()
    if keys:
        blocks.append(("list", ["key {0}: {1}".format(item.get("key_hex"), item.get("how")) for item in keys[:20]]))
    children = verdict.get("children") or facts.get("children") or ()
    rows = [(item.get("sha256") or item.get("case"), item.get("final") or item.get("classification"), item.get("subtype"), " / ".join(str(item[k]) for k in ("how", "via", "tag") if item.get(k)))
            for item in children if isinstance(item, dict)]
    if rows:
        blocks.append(("table", (("Child case", "Verdict", "Type", "Recovered"), rows)))
    return [("Layers", blocks)] if blocks else []


# -- renderers -------------------------------------------------------------------------------------------

def _md(value: Any) -> str:
    text = _clean("" if value is None else value)
    return re.sub(r"([\\`*_\[\]|<>~#!])", r"\\\1", text)


def render_md(title: str, parts: List[Section]) -> str:
    lines = ["# " + _md(title), ""]
    for name, blocks in parts:
        lines += ["## " + _md(name), ""]
        for kind, value in blocks:
            if kind == "p":
                lines += [_md(value), ""]
            elif kind == "list":
                lines += ["- " + _md(item) for item in value] + [""]
            else:
                head, rows = value
                if not rows:
                    lines += ["None.", ""]
                    continue
                lines += ["| " + " | ".join(_md(item) or " " for item in head) + " |", "|" + "---|" * len(head)]
                lines += ["| " + " | ".join(_md(item) or " " for item in row) + " |" for row in rows] + [""]
    return "\n".join(lines).rstrip() + "\n"


def render_html(title: str, final: str, parts: List[Section]) -> str:
    esc = lambda value: html.escape(_clean("" if value is None else value), quote=True)   # noqa: E731
    out = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           "<title>{0}</title><style>{1}</style></head><body><h1>{0}</h1>".format(esc(title), _STYLE),
           '<p><span class="final" style="background:{0}">{1}</span></p>'.format(_COLOURS.get(final, "#4a4a68"), esc(final))]
    for name, blocks in parts:
        out.append("<h2>{0}</h2>".format(esc(name)))
        for kind, value in blocks:
            if kind == "p":
                out.append("<p>{0}</p>".format(esc(value)))
            elif kind == "list":
                out.append("<ul>{0}</ul>".format("".join("<li>{0}</li>".format(esc(item)) for item in value)))
            else:
                head, rows = value
                if not rows:
                    out.append("<p>None.</p>")
                    continue
                top = "<tr>{0}</tr>".format("".join("<th>{0}</th>".format(esc(item)) for item in head)) if any(head) else ""
                body = "".join("<tr>{0}</tr>".format("".join("<td>{0}</td>".format(esc(item)) for item in row)) for row in rows)
                out.append("<table>{0}{1}</table>".format(top, body))
    return "\n".join(out) + "\n</body></html>\n"


# -- files ------------------------------------------------------------------------------------------------

def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_guarded(case: Path, stem: str, suffix: str, text: str, record: Dict[str, str]) -> str:
    """Write ``report.<suffix>`` unless a person changed it since this module wrote it."""
    path = case / (stem + suffix)
    if path.is_file() and _digest(path.read_bytes()) != record.get(path.name):
        path = case / (stem + ".generated" + suffix)
    data = text.encode("utf-8")
    path.write_bytes(data)
    record[path.name] = _digest(data)
    return str(path)


def write(case: Path) -> Dict[str, Any]:
    """Build the report files of a case from its JSON files. Returns the paths and the final verdict."""
    verdict = iocs._json(case / "verdict.json")
    if not verdict:
        raise FileNotFoundError("no verdict.json in {0}".format(case))
    facts, overview = iocs._json(case / "facts.json"), iocs._json(case / "overview.json")
    verdict = final_verdict.finalize(verdict, facts)
    found = iocs.collect(case, verdict, facts)
    parts = sections(case, verdict, facts, overview, found)
    title = "MALNEX_Agent report: {0}".format(case.name[:16])
    parts[-1][1].append(("p", "Generated {0} by MALNEX_Agent {1}.".format(time.strftime("%Y-%m-%d %H:%M"), __version__)))
    state = case / "report.state.json"
    record = {key: str(value) for key, value in iocs._json(state).items()}
    out = {"final": verdict["final"],
           "report_md": _write_guarded(case, "report", ".md", render_md(title, parts), record),
           "report_html": _write_guarded(case, "report", ".html", render_html(title, verdict["final"], parts), record)}
    state.write_text(json.dumps(record, indent=1), encoding="utf-8")
    (case / "ioc.json").write_text(json.dumps({"sha256": case.name, "final": verdict["final"], "indicators": found}, indent=2,
                                              ensure_ascii=False), encoding="utf-8")
    (case / "ioc.csv").write_text(iocs.to_csv(found), encoding="utf-8")
    out.update({"ioc_json": str(case / "ioc.json"), "ioc_csv": str(case / "ioc.csv"), "indicators": len(found)})
    return out