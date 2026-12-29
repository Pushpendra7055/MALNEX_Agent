"""Static script deobfuscation by bounded text rewriting. No expression is ever evaluated by an interpreter.

``deobfuscate(text, kind)`` -> :class:`ScriptView`: the rewritten text plus every decoded inner layer.
"""

from __future__ import annotations

import base64
import binascii
import re
import time
import zlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Tuple
from urllib.parse import unquote

from engine.intake.kinds import decode_text, identify, looks_text

MAX_TEXT = 4 * 1024 * 1024
MAX_ROUNDS = 12
MAX_LAYERS = 24
MAX_GROWTH = 1024 * 1024      # characters variable expansion may add to one script
MAX_BLOB = 32 * 1024 * 1024
TIME_BUDGET = 15.0

# Microsoft Script Encoder tables, derived from the output of Windows' own Scripting.Encoder.
_PICK = "0120121221210212021200122102122100212120200120210212001220012021"
_ENCODED = tuple(bytes(9) + bytes.fromhex(tab) + bytes(22) + bytes.fromhex(rest) for tab, rest in (
    ("57", "2e477a56426a2f26494134325b7672433839704568714f0962442375007e005e00774a615d224b6f4e3b4c50672a7d74542b2d2c306e6b66"
           "352521644d52633f7b782928735933006d55537c3a5f65465831696c5a48275c3d24793760512036"),
    ("6e", "2d755260715e495c627d2936207c7a006b63332b6851667631645443003a007e00452c2a7427374479592f6f26726a397b3f387767534734"
           "785d30235a5b6c485570692e4c21244e5009567335614b583b57226d4d2528464a32413d5f4f4265"),
    ("7b", "323021295b38333d583a3565395c5673664e456b6259785e7d4a6d710060005300422748727531374d5222546a47642d20002e4c5d7e6c6f"
           "797443267625242b28234134092a443f773b55696163506751494f46687c36706e7a2f5f4b5a2c57")))
_ESCAPES = {"@&": "\n", "@#": "\r", "@*": ">", "@!": "<", "@$": "@"}


@dataclass
class ScriptView:
    text: str
    #: (how it was decoded, text) of inner code carried by the script
    layers: List[Tuple[str, str]] = field(default_factory=list)
    #: (how, bytes) of decoded binary content
    blobs: List[Tuple[str, bytes]] = field(default_factory=list)
    #: rewrite name -> number of replacements
    steps: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False


def _decode_block(raw: str) -> str:
    out, index, position = [], 0, 0
    while position < len(raw):
        pair = _ESCAPES.get(raw[position:position + 2])
        if pair is not None:
            out.append(pair)
            position += 2
            index += 1
            continue
        char = raw[position]
        code = ord(char)
        position += 1
        if code == 9 or 32 <= code < 128:
            plain = _ENCODED[int(_PICK[index % 64])][code]
            char = chr(plain) if plain else char
        if code < 128:
            index += 1
        out.append(char)
    return "".join(out)


def decode_encoded_script(text: str) -> str:
    """Every ``#@~^......==`` block replaced by its plain source."""
    output, position = [], 0
    for match in re.finditer(r"#@~\^[A-Za-z0-9+/]{6}==", text):
        if match.start() < position:
            continue
        end = text.find("==^#~@", match.end())
        if end < 0:
            break
        output += [text[position:match.start()], _decode_block(text[match.end():max(match.end(), end - 6)])]
        position = end + 6
    return "".join(output) + text[position:]


def _cut(text: str, opener: str, closer: str) -> str:
    """Block comments removed in linear time (a regex rescans to the end for every unclosed opener)."""
    output, position = [], 0
    while True:
        start = text.find(opener, position)
        end = text.find(closer, start + len(opener)) if start >= 0 else -1
        if end < 0:
            return "".join(output) + text[position:]
        output += [text[position:start], " "]
        position = end + len(closer)


def strip_comments(text: str, kind: str) -> str:
    """Comments removed (help text that names a command is not behaviour)."""
    if kind == "powershell":
        return re.sub(r"(?m)(^|\s)#(?!@~\^)[^\r\n]*", r"\1", _cut(text, "<#", "#>"))
    if kind in ("vbscript", "vbe", "vba"):
        return re.sub(r"(?im)^[ \t]*(?:'|rem\b)[^\r\n]*", "", text)
    if kind in ("javascript", "jse"):
        return re.sub(r"(?m)(^|[\s;{}])//[^\r\n]*", r"\1", _cut(text, "/*", "*/"))
    if kind == "batch":
        return re.sub(r"(?im)^[ \t]*@?(?:rem\b|::)[^\r\n]*", "", text)
    if kind in ("html", "hta", "wsf"):
        return _cut(text, "<!--", "-->")
    if kind == "python":
        return re.sub(r"(?m)(^|\s)#(?!!)[^\r\n]*", r"\1", text)
    return text


_Q = r"(?:'([^'\r\n]{0,200000})'|\"([^\"\r\n]{0,200000})\")"      # one quoted literal, two groups
_QN = r"(?:'[^'\r\n]{0,200000}'|\"[^\"\r\n]{0,200000}\")"          # the same without groups
_EMPTY = r"(?:''|\"\")"
_NUM = r"(?:0x[0-9a-f]{1,4}|&h[0-9a-f]{1,4}|\d{1,7})"
_CAST = r"\(?\s*\[(?:System\.)?char\]\s*\(?\s*(?:\[int\])?\s*\$_\s*(?:-bxor\s*(" + _NUM + r"))?\s*\)?\s*\)?"
_JOIN = r"(?:\s*\)*\s*-join\s*" + _EMPTY + r")?"


def _literal(value: str) -> str:
    return "'" + value.replace("'", "\u2019") + "'"


def _number(text: str) -> int:
    text = text.strip().lower()
    return int(text[2:], 16) if text.startswith(("0x", "&h")) else int(text)


def _chars(numbers: str, mask: int = 0) -> str:
    out = []
    for item in re.findall(_NUM, numbers, re.I)[:200000]:
        value = _number(item) ^ mask
        if 0 < value < 0x110000 and not 0xD800 <= value < 0xE000:
            out.append(chr(value))
    return "".join(out)


def _b64(text: str) -> bytes:
    text = re.sub(r"\s+", "", text).rstrip("=")
    if not 8 <= len(text) <= MAX_BLOB or not re.fullmatch(r"[A-Za-z0-9+/_-]+", text):
        return b""
    try:
        return base64.b64decode(text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return b""


def inflate(data: bytes, limit: int = MAX_BLOB) -> bytes:
    """zlib / gzip / raw deflate, output capped."""
    for bits in (47, -15):
        try:
            output = zlib.decompressobj(bits).decompress(data, limit)
        except zlib.error:
            continue
        if output:
            return output
    return b""


def _safe_char(value: int) -> str:
    special = {10: " ", 13: " ", 34: "\u2019", 39: "\u2019", 92: "\\\\"}
    return special.get(value, chr(value) if value >= 32 and not 0xD800 <= value < 0xE000 else " ")


def _pairs(match: "re.Match[str]") -> List[str]:
    raw = match.groups()
    return [(raw[i] if raw[i] is not None else raw[i + 1]) or "" for i in range(0, len(raw) - 1, 2)]


def _items(text: str) -> List[str]:
    return [a or b for a, b in re.findall(r"'([^'\r\n]*)'|\"([^\"\r\n]*)\"", text)]


class _Rewriter:
    def __init__(self) -> None:
        self.view = ScriptView("")
        self.seen = set()
        self.grown = 0

    def grow(self, size: int) -> bool:
        if self.grown + size > MAX_GROWTH:
            self.view.truncated = True
            return False
        self.grown += size
        return True

    def sub(self, name: str, pattern: str, function: Callable, text: str, flags: int = re.I) -> str:
        output, number = re.subn(pattern, function, text, flags=flags)
        if number and output != text:
            self.view.steps[name] = self.view.steps.get(name, 0) + number
        return output

    def keep(self, how: str, blob: bytes) -> str:
        """Store decoded bytes as a layer; returns the text form ("" when binary, short or already seen)."""
        if len(blob) < 4 or blob in self.seen or len(self.view.layers) + len(self.view.blobs) >= MAX_LAYERS:
            return ""
        self.seen.add(blob)
        if looks_text(blob):
            text = decode_text(blob[:MAX_TEXT])
            self.view.layers.append((how, text))
            return text
        plain = inflate(blob) if len(blob) >= 24 else b""
        if len(plain) >= 16 and (looks_text(plain) or plain[:2] == b"MZ" or blob[:2] == b"\x1f\x8b"):
            return self.keep(how + " -> inflate", plain)
        if len(blob) >= 64:
            self.view.blobs.append((how, blob))
        return ""

    # -- shared literal arithmetic ------------------------------------------------------------------
    def common(self, text: str) -> str:
        text = self.sub("concatenation", _Q + r"\s*[+&]\s*(?:_\s*\r?\n\s*)?" + _Q, lambda m: _literal("".join(
            item for item in m.groups() if item)), text)
        return self.sub("replace", _Q + r"\s*\.\s*replace\s*\(\s*" + _Q + r"\s*,\s*" + _Q + r"\s*\)", self._replace, text)

    @staticmethod
    def _replace(match: "re.Match[str]") -> str:
        value, old, new = _pairs(match)[:3] if len(match.groups()) == 6 else _pairs(match)
        if not old or len(value) * max(1, len(new)) > MAX_BLOB:
            return match.group(0)
        return _literal(value.replace(old, new)[:MAX_TEXT])

    def variables(self, text: str, assign: str, token: str) -> str:
        """Names assigned exactly once, to one literal, are replaced where they are joined or invoked.

        ``token`` matches any variable reference, name in group 1. One pass for all names; its growth is capped.
        """
        found: Dict[str, List[str]] = {}
        for match in re.finditer(assign, text, re.I | re.M):
            found.setdefault(match.group(1).lower(), []).append((match.group(2) if match.group(2) is not None else match.group(3)) or "")
        if not found:
            return text
        writes = Counter(match.group(1).lower() for match in re.finditer(token + r"\s*\+?=(?!=)", text, re.I))
        single = {name: _literal(values[0]) for name, values in found.items()
                  if len(values) == 1 and len(values[0]) <= 200000 and writes[name] <= 1}
        used = [0]

        def expand(match: "re.Match[str]") -> str:
            value = single.get(match.group(1).lower())
            if value is None or not self.grow(len(value)):
                return match.group(0)
            used[0] += 1
            return value

        text = re.sub(r"(?:(?<=[+&(,.;=])|(?<=[+&(,;=]\s)|(?<=\biex\s))" + token + r"(?=\s*(?:[+&),;|.\r\n]|$))", expand, text, flags=re.I)
        if used[0]:
            self.view.steps["variable"] = self.view.steps.get("variable", 0) + used[0]
        return text

    # -- PowerShell -----------------------------------------------------------------------------------
    def powershell(self, text: str) -> str:
        text = self.sub("backtick", r"(?<=[\w-])`(?=\w)|`(?=[^nrt0abfveu\s`\"'$])", lambda m: "", text)
        text = self.sub("char codes", _Q + r"\s*(?:-split\s*" + _QN + r"|\.split\(\s*" + _QN + r"\s*\))\s*\)*\s*\|\s*(?:%|foreach(?:-object)?)\s*\{\s*" + _CAST + r"\s*\}" + _JOIN,
                        lambda m: _literal(_chars(m.group(1) or m.group(2) or "", _number(m.group(3)) if m.group(3) else 0)), text)
        text = self.sub("char codes", r"(?<![\w,\s])@?\(?\s*((?:" + _NUM + r"\s*,\s*){3,200000}" + _NUM + r")\s*\)?\s*\|\s*(?:%|foreach(?:-object)?)\s*\{\s*" + _CAST + r"\s*\}" + _JOIN,
                        lambda m: _literal(_chars(m.group(1), _number(m.group(2)) if m.group(2) else 0)), text)
        text = self.sub("char codes", r"(?:-join\s*)?\(?\s*\[(?:System\.)?char\[\]\]\s*\(?@?\(?\s*((?:" + _NUM + r"\s*,\s*){1,20000}" + _NUM + r")\s*\)?" + _JOIN,
                        lambda m: _literal(_chars(m.group(1))), text)
        text = self.sub("char codes", r"\[(?:System\.)?char\]\s*\(?\s*(" + _NUM + r")\s*\)?", lambda m: _literal(_chars(m.group(1))), text)
        text = self.sub("format operator", _Q + r"\s*-f\s*((?:" + _QN + r"\s*,\s*){0,200}" + _QN + r")", self._format, text)
        text = self.sub("replace", _Q + r"\s*-[ci]?replace\s*" + _Q + r"\s*,\s*" + _Q, self._replace, text)
        text = self.sub("reverse", _Q + r"\s*\[\s*-1\s*\.\.\s*-[^\]\r\n]{1,120}\]" + _JOIN,
                        lambda m: _literal((m.group(1) or m.group(2) or "")[::-1]), text)
        text = self.sub("parentheses", r"(?<![\w\]])\(\s*('[^'\r\n]*')\s*\)", lambda m: m.group(1), text)
        text = self.sub("base64", r"(?:\[[\w.]*Encoding\]::(\w+)\.GetString\s*\(\s*)?\[(?:System\.)?Convert\]::FromBase64String\s*\(?\s*" + _Q + r"\s*\)?\s*\)?",
                        self._ps_base64, text)
        for match in re.finditer(r"(?:^|[\s'\"])[-/\u2013]e(?:nc(?:odedcommand)?|c|ncod\w*)?\s+['\"]?([A-Za-z0-9+/=]{16,})", text, re.I):
            blob = _b64(match.group(1))
            if blob and blob[1::2].count(0) > 0.6 * len(blob[1::2]) and self.keep("base64 -EncodedCommand", blob):
                self.view.steps["encoded command"] = self.view.steps.get("encoded command", 0) + 1
        return self.variables(text, r"\$([\w:]+)\s*=\s*" + _Q + r"\s*(?=;|\r|\n|$)", r"\$\{?([\w:]+)\}?")

    @staticmethod
    def _format(match: "re.Match[str]") -> str:
        template = (match.group(1) if match.group(1) is not None else match.group(2)) or ""
        values = _items(match.group(3))
        return _literal(re.sub(r"\{(\d{1,3})\}", lambda m: values[int(m.group(1))] if int(m.group(1)) < len(values) else m.group(0),
                               template)[:MAX_TEXT])

    def _ps_base64(self, match: "re.Match[str]") -> str:
        blob = _b64(match.group(2) or match.group(3) or "")
        if not blob:
            return match.group(0)
        wide = (match.group(1) or "").lower() == "unicode"
        text = self.keep("base64 (UTF-16)" if wide else "base64", b"\xff\xfe" + blob if wide else blob)
        return _literal(text) if text and len(text) < 100000 and "\n" not in text else match.group(0)

    # -- VBScript / VBA ----------------------------------------------------------------------------------
    def vbscript(self, text: str) -> str:
        text = re.sub(r"[ \t]_[ \t]*\r?\n", " ", text)
        text = self.sub("char codes", r"\bchr[wb]?\$?\s*\(\s*(" + _NUM + r")\s*\)", lambda m: '"' + _safe_char(_number(m.group(1))) + '"', text)
        text = self.sub("char codes", r"\bchr[wb]?\$?\s*\(\s*(\d{1,6})\s*([-+*/]|xor)\s*(\d{1,6})\s*\)", self._vb_math, text)
        text = self.sub("reverse", r"\bStrReverse\s*\(\s*\"([^\"\r\n]*)\"\s*\)", lambda m: '"' + m.group(1)[::-1] + '"', text)
        text = self.sub("replace", r"\bReplace\s*\(\s*" + _Q + r"\s*,\s*" + _Q + r"\s*,\s*" + _Q + r"\s*\)", self._replace, text)
        return self.variables(text, r"^\s*(?:const\s+)?(\w+)\s*=\s*" + _Q + r"\s*(?=:|\r|\n|$)", r"\b(\w+)\b")

    @staticmethod
    def _vb_math(match: "re.Match[str]") -> str:
        left, op, right = int(match.group(1)), match.group(2).lower(), int(match.group(3))
        value = {"+": left + right, "-": left - right, "*": left * right, "/": left // right if right else 0, "xor": left ^ right}[op]
        return '"' + _safe_char(value if 0 <= value < 0x110000 else 32) + '"'

    # -- JavaScript ----------------------------------------------------------------------------------------
    def javascript(self, text: str) -> str:
        text = self.sub("escape", r"\\x([0-9a-f]{2})|\\u([0-9a-f]{4})", lambda m: _safe_char(int(m.group(1) or m.group(2), 16)), text)
        text = self.sub("char codes", r"String\s*(?:\.\s*fromCharCode|\[\s*['\"]fromCharCode['\"]\s*\])\s*\(\s*(" + _NUM + r"(?:\s*,\s*" + _NUM + r"){0,20000})\s*\)",
                        lambda m: _literal(_chars(m.group(1))), text)
        text = self.sub("reverse", _Q + r"\s*\.split\(\s*" + _EMPTY + r"\s*\)\s*\.reverse\(\s*\)\s*\.join\(\s*" + _EMPTY + r"\s*\)",
                        lambda m: _literal((m.group(1) or m.group(2) or "")[::-1]), text)
        text = self.sub("join", r"\[\s*(" + _QN + r"(?:\s*,\s*" + _QN + r"){1,5000})\s*,?\s*\]\s*\.join\(\s*" + _EMPTY + r"\s*\)",
                        lambda m: _literal("".join(_items(m.group(1)))), text)
        text = self.sub("replace", _Q + r"\s*\.replace\(\s*/([^/\r\n\\\[\](){}.*+?|^$]{1,40})/g[im]*\s*,\s*" + _Q + r"\s*\)",
                        lambda m: _literal((m.group(1) or m.group(2) or "").replace(m.group(3), m.group(4) or m.group(5) or "")), text)
        text = self.sub("unescape", r"\b(?:unescape|decodeURIComponent|decodeURI)\s*\(\s*" + _Q + r"\s*\)", self._unescape, text)
        text = self.sub("base64", r"\batob\s*\(\s*" + _Q + r"\s*\)", self._atob, text)
        return self.variables(text, r"\b(?:var|let|const)\s+([\w$]+)\s*=\s*" + _Q + r"\s*(?=;|,|\r|\n|$)",
                              r"(?<![\w$.])([\w$]+)(?![\w$])")

    def _unescape(self, match: "re.Match[str]") -> str:
        value = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: _safe_char(int(m.group(1), 16)), match.group(1) or match.group(2) or "")
        plain = unquote(value, "latin-1")
        if len(plain) > 40:
            self.keep("unescape", plain.encode("utf-8", "replace"))
        return _literal(plain.replace("\r", " ").replace("\n", " "))

    def _atob(self, match: "re.Match[str]") -> str:
        text = self.keep("base64 (atob)", _b64(match.group(1) or match.group(2) or ""))
        return _literal(text) if text and "\n" not in text and len(text) < 100000 else match.group(0)

    # -- Batch -----------------------------------------------------------------------------------------------
    def batch(self, text: str) -> str:
        text = self.sub("caret", r"\^(?=[^\s^])", lambda m: "", text)
        values: Dict[str, List[str]] = {}
        for match in re.finditer(r"(?:^|[&(])\s*@?set\s+\"?([^\s=/\"]{1,60})=([^\r\n&\"]{0,8000})", text, re.I | re.M):
            values.setdefault(match.group(1).lower(), []).append(match.group(2))
        single = {name: items[0] for name, items in values.items() if len(items) == 1}

        def expand(match: "re.Match[str]") -> str:
            value = single.get(match.group(1).lower())
            if value is None or not self.grow(len(value)):
                return match.group(0)
            if match.group(2):
                start = int(match.group(2))
                start = max(0, len(value) + start) if start < 0 else start
                if match.group(3) is None:
                    return value[start:]
                length = int(match.group(3))
                return value[start:start + length] if length >= 0 else value[start:length]
            return value

        return self.sub("variable", r"[%!]([^\s%!:=]{1,60})(?::~(-?\d{1,4})(?:,(-?\d{1,4}))?)?[%!]", expand, text)


def script_parts(text: str) -> List[Tuple[str, str]]:
    """(language, code) of the script blocks of an HTML / HTA / WSF file."""
    parts = []
    for match in re.finditer(r"<script([^>]{0,500})>(.*?)(?:</script|\Z)", text, re.I | re.S):
        code = re.sub(r"<!\[CDATA\[|\]\]>", "", match.group(2))
        if code.strip():
            parts.append(("vbscript" if "vbs" in match.group(1).lower() else "javascript", code))
        if len(parts) >= 100:
            break
    return parts


_BASE = {"jse": "javascript", "vbe": "vbscript", "vba": "vbscript"}


def deobfuscate(text: str, kind: str, budget: float = TIME_BUDGET, _depth: int = 0) -> ScriptView:
    started = time.monotonic()
    rewriter = _Rewriter()
    view = rewriter.view
    view.truncated = len(text) > MAX_TEXT
    text = text[:MAX_TEXT]
    if "#@~^" in text:
        text = decode_encoded_script(text)
        view.steps["script encoder"] = 1
    base = _BASE.get(kind, kind)
    text = re.sub(r"\s{200,}", "\n" if base != "batch" else " ", strip_comments(text, kind))     # padding; also keeps the rewrites linear
    passes: List[Callable[[str], str]] = [rewriter.common]
    if base in ("powershell", "vbscript", "javascript", "batch"):
        passes.append(getattr(rewriter, base))
    if kind in ("html", "hta", "wsf"):
        passes += [getattr(rewriter, language) for language in sorted({item[0] for item in script_parts(text)})]
    if base != "powershell" and re.search(r"(?i)p[\^\"'+& ]{0,6}owershell|pwsh", text):
        passes.append(rewriter.powershell)
    for _round in range(MAX_ROUNDS):
        before = text
        for step in passes:
            text = step(text)
        if text == before:
            break
        if time.monotonic() - started > budget or len(text) > 2 * MAX_TEXT:
            view.truncated = True
            break
    if base != "powershell" and rewriter.powershell not in passes and re.search(r"(?i)powershell|pwsh", text):
        text = rewriter.powershell(text)
    # long stand-alone Base64 / hex literals: embedded files or the next stage
    for match in re.finditer(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=])", text):
        run = match.group(0)
        if re.fullmatch(r"[0-9A-Fa-f]+", run) and len(run) % 2 == 0:
            rewriter.keep("hex literal", bytes.fromhex(run))
        elif len(set(run)) > 12:
            rewriter.keep("base64 literal", _b64(run))
    view.text = text
    if _depth < 4:
        for index, (how, inner) in enumerate(list(view.layers)):
            remaining = budget - (time.monotonic() - started)
            if remaining <= 0.5:
                view.truncated = True
                break
            inner_kind = identify(inner[:200000].encode("utf-8", "replace"))[0]
            child = deobfuscate(inner, inner_kind if inner_kind in ("powershell", "vbscript", "javascript", "batch", "hta", "html")
                                else base, remaining, _depth + 1)
            view.layers[index] = (how, child.text)
            view.layers.extend((how + " -> " + name, value) for name, value in child.layers)
            view.blobs.extend((how + " -> " + name, value) for name, value in child.blobs)
            for name, number in child.steps.items():
                view.steps[name] = view.steps.get(name, 0) + number
        del view.layers[MAX_LAYERS:], view.blobs[MAX_LAYERS:]
    return view
