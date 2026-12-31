"""The final answer for a case: MALWARE, PUP or CLEAN.

``finalize`` turns the engine's four classes into the three an analyst acts on. INCONCLUSIVE is returned only
when the code that matters could not be read; it then says why and what to do next. A suspicion on readable
code always gets a decision, but never a silent one: ``warnings`` and ``needs_review`` carry what is open.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

MALWARE, PUP, CLEAN, INCONCLUSIVE = "MALWARE", "PUP", "CLEAN", "INCONCLUSIVE"
SUSPICION_SCORE = 40        # the engine's own SUSPICIOUS / PUP band starts here
STRONG_EVIDENCE = 15
_WEIGHT = re.compile(r"^\[([+-]?\d+)\]\s*(.*)", re.S)
_HIDDEN_NOTE = "inconclusive, not clean: "


def weights(lines: Any) -> List[tuple]:
    """``[(weight, text)]`` of the formatted evidence lines in verdict.json."""
    output = []
    for line in lines or ():
        match = _WEIGHT.match(str(line))
        output.append((int(match.group(1)), match.group(2)) if match else (0, str(line)))
    return output


def _dotnet(verdict: Dict[str, Any], facts: Dict[str, Any]) -> Dict[str, Any]:
    value = verdict.get("dotnet") or facts.get("dotnet") or {}
    return value if isinstance(value, dict) else {}


def hidden_reason(verdict: Dict[str, Any], facts: Dict[str, Any]) -> str:
    """Why the code that matters is not readable ("" when it is)."""
    dotnet = _dotnet(verdict, facts)
    if dotnet.get("code_visible") is False:
        return dotnet.get("hidden_reason") or "the .NET method bodies are not readable"
    exempt = False
    for note in verdict.get("notes") or ():
        if str(note).startswith(_HIDDEN_NOTE):
            reason = str(note)[len(_HIDDEN_NOTE):]
            if reason.startswith("installer / wrapper") and pyinstaller_children_triaged(verdict, facts):
                exempt = True   # the bundle's Python code was decompiled and triaged as child cases
                continue
            return reason
    if "payload not visible" in str(verdict.get("subtype", "")).lower() and not exempt:
        return "the payload is not visible in the file as stored"
    if str(facts.get("hidden_reason") or ""):
        return str(facts["hidden_reason"])
    return ""


def pyinstaller_children_triaged(verdict: Dict[str, Any], facts: Dict[str, Any]) -> bool:
    """The PyInstaller step decompiled the bundle's Python code (entry scripts / PyArmor sources) and those
    children were triaged as their own cases: the wrapper's payload *was* analysed."""
    record = ((facts.get("lang") or {}).get("pyinstaller") or {}) if isinstance(facts.get("lang"), dict) else {}
    names = [str(name) for name in record.get("children") or () if str(name).lower().endswith(".py")]
    if not names:
        return False
    triaged = [item for item in verdict.get("children") or () if isinstance(item, dict)
               and str(item.get("via", "")).startswith("pyinstaller step:") and not item.get("error")
               and item.get("classification")]
    return bool(triaged)


def _open_points(verdict: Dict[str, Any], facts: Dict[str, Any]) -> List[str]:
    points: List[str] = []
    packing = facts.get("packing") or {}
    layers = facts.get("layers") or {}
    payloads = verdict.get("final_payloads") or layers.get("final_payloads") or []
    visible = _dotnet(verdict, facts).get("code_visible") is True
    if packing.get("packed_likelihood") in ("likely", "very_likely") and not payloads and not visible:
        points.append("the file looks packed ({0}) and no payload was recovered: a hidden payload is not covered by this "
                      "verdict".format(str(packing["packed_likelihood"]).replace("_", " ")))
    if any(str(note).startswith("wrapper:") for note in verdict.get("notes") or ()) and not pyinstaller_children_triaged(
            verdict, facts):
        points.append("installer / wrapper: the files it carries or downloads are not covered by this verdict")
    if (facts.get("timings") or {}).get("dotnet_error"):
        points.append("the .NET route failed: " + str(facts["timings"]["dotnet_error"]))
    return points


#: protectors whose code is virtualized: no static key or recipe recovers it
VIRTUALIZERS = ("Themida", "WinLicense", "VMProtect", "Enigma", "Code Virtualizer", "Obsidium")


def virtualizer(facts: Dict[str, Any]) -> str:
    packers = (facts.get("packing") or {}).get("packers") or [] if isinstance(facts.get("packing"), dict) else []
    return next((str(name) for name in packers if str(name) in VIRTUALIZERS), "")


def _unpack_step(reason: str, protector: str = "") -> str:
    low = reason.lower()
    if protector:
        return ("{0} virtualizes the code, so no static recipe or key recovers it: judge the file by its signer and by what "
                "drops or loads it (the parent case), or dump it after the protector finishes with mal_unpack on an isolated "
                "VM ([DYNAMIC], needs the analyst's consent)".format(protector))
    if ".net" in low or "il " in low:
        return "recover the protected IL (static string / resource keys first); a memory dump is [DYNAMIC] and needs the analyst's consent"
    if "commercial protector" in low:
        return ("judge the file by what drops or loads it (the parent case) and by its signer; the protected code needs a dump "
                "after the protector finishes, which is [DYNAMIC] and needs the analyst's consent")
    if "installer" in low or "wrapper" in low:
        return "extract the embedded files and triage each one"
    if "visual basic" in low:
        return "decompile the VB6 p-code / native code with a VB decompiler"
    return ("dump it after it unpacks itself: case \u203a Actions \u203a Run mal_unpack on an isolated VM with a snapshot "
            "([DYNAMIC], confirm this sample; it stops as soon as the unpacked code appears); or find the key or decoder in "
            "the code and write a decode recipe")


def _launcher(evidence: List[tuple]) -> str:
    return next((text for _weight, text in evidence if text.startswith("companion script launcher: ")), "")


def finalize(verdict: Dict[str, Any], facts: Dict[str, Any]) -> Dict[str, Any]:
    """A copy of ``verdict`` with ``final``, ``reason``, ``next_step``, ``warnings`` and ``needs_review``."""
    out = dict(verdict)
    label = str(verdict.get("classification") or "").upper()
    score = int(verdict.get("score") or 0)
    evidence = sorted((item for item in weights(verdict.get("evidence")) if item[0] > 0), key=lambda item: -item[0])
    top = "; ".join(text for _weight, text in evidence[:2])
    subtype = str(verdict.get("subtype") or "")
    dual = _dual_use(verdict, label, score)
    if dual:
        # a hacktool / red-team tool / game cheat / keygen is a dual-use PUP; it stays MALWARE only when it drops or
        # carries malware, or does harm no tool needs (ransomware, file infection, implant / C2 ...)
        out["dual_use"] = {"engine_class": label, "engine_subtype": subtype}
        label, subtype = "PUP/PUA", dual
        out.update(classification="PUP/PUA", subtype=dual)
    patterns = dict(facts.get("learned") or {})
    patterns.update({k: v for k, v in (facts.get("code_patterns") or {}).items() if v})
    if label == "MALWARE" and patterns.get("subtype") and (not subtype or subtype.startswith(("Loader", "Generic"))):
        # the call-graph step named the loader's job: "Shellcode loader, *.png payload (DLL side-loading)"
        subtype = patterns["subtype"] + (" (DLL side-loading)" if "side-loading" in subtype and "side-loading" not in patterns["subtype"] else "")
        out["subtype"] = subtype
    hidden = hidden_reason(verdict, facts)
    warnings = _open_points(verdict, facts)
    step = ""
    if label == "MALWARE":
        final, reason = MALWARE, (subtype + ": " if subtype else "") + (top or "malicious behaviour corroborated")
        if hidden:
            warnings.insert(0, "part of the code is hidden: " + hidden)
        step = "contain the file; report the IOCs" + ("; recover the hidden payload" if hidden or not (
            verdict.get("final_payloads")) and warnings else "")
        if patterns.get("next_step"):
            step += "; " + patterns["next_step"]
    elif label in ("PUP/PUA", "PUP"):
        hints = [str(item) for item in verdict.get("family_hints") or ()]
        final, reason = PUP, (subtype + ": " if subtype else "") + (hints[0] if hints else top or "potentially unwanted software")
        if hidden:
            warnings.insert(0, "part of the code is hidden: " + hidden)
        step = "decide by policy: allow only where the tool is wanted"
    elif hidden:
        final, reason, step = INCONCLUSIVE, "the code that matters is not readable: " + hidden, _unpack_step(hidden, virtualizer(facts))
        warnings.insert(0, "not clean: nothing malicious was seen because the code was not seen")
    elif label in ("LEGITIMATE", "SUSPICIOUS-INCONCLUSIVE") and _launcher(evidence):
        final = INCONCLUSIVE
        reason = _launcher(evidence)[len("companion script launcher: "):]
        warnings.insert(0, "not clean: this file only starts a script; the verdict belongs to that script")
        step = "find the script next to the program and triage it (malnex triage <script>)"
    elif label == "LEGITIMATE" and _decided(verdict, evidence, strict=True) and score >= NOT_CLEAN_SCORE:
        # not clean: the engine's own evidence shows malware-only or unwanted behaviour, only too little of it
        final, reason, chain = _decided(verdict, evidence, strict=True)
        warnings.insert(0, "the local score is low ({0}/100) but the evidence shows {1}: not clean".format(score, chain))
        out["confidence"] = 60
        step = "contain the file; confirm with the AI investigation" if final == MALWARE else "decide by policy: allow only where the tool is wanted"
    elif label == "LEGITIMATE":
        final = CLEAN
        reason = "no malicious or unwanted behaviour in the code that was read"
        good = [text for weight, text in weights(verdict.get("mitigating")) if weight < 0]
        reason += " ({0})".format(good[0]) if good else ""
        if score >= 20:
            warnings.append("weak indicators remain (score {0}/100): {1}".format(score, top))
        step = "none" if not warnings else "review the open points in warnings"
    elif label == "SUSPICIOUS-INCONCLUSIVE" and _decided(verdict, evidence):
        # readable code, suspicious: the behaviour the evidence shows decides it (INCONCLUSIVE only when nothing fits)
        final, reason, chain = _decided(verdict, evidence)
        warnings.insert(0, "decided from the behaviour evidence ({0}), not from a family rule: lower confidence".format(chain))
        out["confidence"] = min(int(verdict.get("confidence") or 50) + 10, 75) if final != CLEAN else 60
        step = ("contain the file; report the IOCs; confirm with the AI investigation or a family rule" if final == MALWARE else
                "decide by policy: allow only where the tool is wanted" if final == PUP else "none")
    elif label == "SUSPICIOUS-INCONCLUSIVE":
        ai_flag = subtype.lower().startswith("ai flagged")
        if score >= SUSPICION_SCORE or ai_flag or (evidence and evidence[0][0] >= STRONG_EVIDENCE):
            # suspicious is not "potentially unwanted": PUP is for software that does what it says but is unwanted
            final = INCONCLUSIVE
            reason = "suspicious but not proven malicious (score {0}/100): {1}".format(score, top or subtype or "see the evidence")
        else:
            final = CLEAN
            reason = "readable code with weak indicators only (score {0}/100): {1}".format(score, top or "none named")
        warnings.insert(0, "the local engine called this SUSPICIOUS; {0} is the closest final class, not a confirmation".format(final))
        step = "review the top functions (AI trigger: borderline verdict) before relying on this"
    else:
        final = INCONCLUSIVE
        reason = "no verdict was produced for this file" + (": " + str(verdict["error"]) if verdict.get("error") else "")
        step = "check the case logs and re-run the triage"
    image = _unpacked_child(verdict)
    pending = _pending_unpack(verdict) if image is None else ""
    unpack = verdict.get("static_unpack") if isinstance(verdict.get("static_unpack"), dict) else {}
    lost = image is None and not pending and str(unpack.get("status") or "").startswith("unpacked") and final == CLEAN
    if lost:
        # unpacked, but the unpacked program got no verdict (its analysis failed or is still running): what was read is
        # the packer stub, which is never a reason for CLEAN
        final, reason = INCONCLUSIVE, ("packed with {0} and unpacked, but the unpacked program has no verdict yet: only the "
                                       "packer stub was read, which says nothing about the program").format(unpack.get("packer") or "a packer")
        step = "re-triage this case (the unpacked program is analysed first and decides the verdict)"
        warnings.insert(0, "not clean: the unpacked program was not analysed")
    if pending:
        # a known packer that was not unpacked: what was analysed is its stub, not the program
        dynamic = (verdict.get("static_unpack") or {}).get("method") == "dynamic"
        step = ("unpack it: case Summary \u203a Run mal_unpack and analyse (isolated VM with a snapshot; confirm this sample; "
                "it stops as soon as the unpacked code appears; CLI: unpack_tool.py dynamic); every dumped stage is then "
                "triaged and decides the verdict" if dynamic else
                "unpack it: case Summary \u203a Unpack by emulation and analyse (confirm this sample; CLI: unpack_tool.py "
                "emuunpack), or turn on Settings \u203a Unpack known packers by emulation; the unpacked program then decides the verdict")
        if final in (MALWARE, PUP):
            warnings.insert(0, "packed with {0} and not unpacked: the program itself was not analysed yet".format(pending))
        else:
            final, reason = INCONCLUSIVE, ("packed with {0}: not analysed yet. Only the packer stub is visible, and it says "
                                           "nothing about the program, so it was not decompiled; unpack it first").format(pending)
            warnings = [item for item in warnings if not item.startswith(_PACKED_WARNINGS + ("the local engine called this",))]
            warnings.insert(0, "not clean: the packed program was not analysed yet")
            tried = ((verdict.get("static_unpack") or {}).get("learned_failed") or [])[:1]
            if tried:
                reason += ". The learned recipe {0} recognised this packer but did not unpack this file: {1}".format(
                    tried[0].get("id"), tried[0].get("reason"))
    if image is not None and final not in (MALWARE, PUP):
        # a whole-file unpack (UPX): the parent is this same program, packed. Its verdict is the unpacked program's
        # (a MALWARE or PUP child already raised the parent in children.combine)
        name = str(image.get("sha256") or "")[:12]
        child = ENGINE_TO_FINAL.get(str(image.get("classification") or "").upper(), INCONCLUSIVE)
        warnings = [item for item in warnings if not item.startswith(_PACKED_WARNINGS)]
        if child == CLEAN:
            final, reason, step = CLEAN, "packed ({0}); the unpacked program (child case {1}) is clean: {2}".format(
                image.get("via") or "static unpack", name, image.get("subtype") or "no malicious behaviour"), "none"
        else:
            final = child if child in (MALWARE, PUP) else INCONCLUSIVE
            reason = "packed ({0}); the unpacked program (child case {1}) is {2}: {3}".format(
                image.get("via") or "static unpack", name, child, image.get("subtype") or "see the child case")
            step = "open child case {0}: the verdict is decided there".format(name)
        warnings.insert(0, "the verdict is the unpacked program's (child case {0})".format(name))
    if final == INCONCLUSIVE and verdict.get("model_rationale"):
        # the AI read the case and could not decide either: what it saw is still worth showing
        reason += " | AI: " + str(verdict["model_rationale"])[:300]
    if verdict.get("ai_cleared") and final == CLEAN:
        warnings.insert(0, "CLEAN from the AI review of the code (the local engine called it SUSPICIOUS): check the AI tab")
    out["justification"] = justify(verdict, facts, image) if final == CLEAN else []
    out.update({"final": final, "reason": reason, "next_step": step, "warnings": warnings,
                "needs_review": bool(final == INCONCLUSIVE or label == "SUSPICIOUS-INCONCLUSIVE"
                                     or (final == CLEAN and warnings and image is None))})
    return out


#: behaviour that is malware on its own, and pairs that are malware together (categories from the evidence)
MALICIOUS_ALONE = frozenset({"credential_theft", "keylogging", "ransomware", "crypto_clipper", "file_infector", "usb_worm",
                             "raw_ip_downloader", "packed_dropper", "crypto_mining", "injection", "remote_control",
                             "hacktool", "known_family_code", "evasive_code"})
MALICIOUS_PAIRS = ({"persistence", "network"}, {"persistence", "download_execute"}, {"download_execute", "evasion"},
                   {"surveillance", "network"}, {"privilege", "persistence"}, {"anti_debug", "network", "persistence"},
                   {"encrypted_payload", "persistence"}, {"side_loading", "encrypted_payload"})
PUP_PREFIX = "pup_"
#: behaviour no legitimate program has: a LEGITIMATE file with it (score >= NOT_CLEAN_SCORE) is not clean
HARM_ONLY = frozenset({"credential_theft", "keylogging", "ransomware", "crypto_clipper", "file_infector", "usb_worm",
                       "raw_ip_downloader", "packed_dropper"})
NOT_CLEAN_SCORE = 20
#: a dual-use tool stays MALWARE with any of these (harm no tool needs, an implant, a dropper of something else)
TOOL_HARM = frozenset({"ransomware", "file_infector", "usb_worm", "crypto_clipper", "packed_dropper", "raw_ip_downloader",
                       "c2", "remote_control", "keylogging", "crypto_mining", "known_family_code"})
_DUAL = re.compile(r"hack ?tool|hktl|red.?team|pentest|offensive|game ?cheat|cheat|trainer|keygen|crack|patcher|"
                   r"mimikatz|rubeus|certify|sharphound|seatbelt|lazagne|nirsoft|psexec|netcat|nmap|metasploit", re.I)


def _dual_use(verdict: Dict[str, Any], label: str, score: int) -> str:
    """The PUP subtype of a hacktool / red-team tool / game cheat / keygen, or "" (not one, or it does real harm)."""
    cats = {str(item) for item in verdict.get("categories") or ()}
    subtype = str(verdict.get("subtype") or "")
    hints = [str(item) for item in verdict.get("family_hints") or ()]
    rules = ["{0} {1}".format(item.get("rule"), item.get("family")) for item in verdict.get("family_rules") or ()
             if isinstance(item, dict)]
    named = next((text for text in [subtype] + hints + rules if _DUAL.search(text)), "")
    if not (named or "hacktool" in cats):
        return ""
    if label == "LEGITIMATE" and score < NOT_CLEAN_SCORE:
        return ""
    if label not in ("MALWARE", "SUSPICIOUS-INCONCLUSIVE", "LEGITIMATE") or cats & TOOL_HARM:
        return ""
    if any(not _DUAL.search(text) for text in rules):
        return ""   # a malware family rule matches too
    if any(str(item.get("classification") or "").upper() == "MALWARE" for item in verdict.get("children") or ()
           if isinstance(item, dict)):
        return ""   # it drops or carries malware: the tool is the dropper
    low = " ".join([subtype] + hints + rules).lower()
    kind = ("GameCheat" if "cheat" in low or "trainer" in low else "Keygen" if "keygen" in low or "crack" in low or "patch" in low
            else "RedTeam" if any(word in low for word in ("red", "pentest", "offensive", "mimikatz", "rubeus", "certify",
                                                          "sharphound", "seatbelt", "metasploit")) else "Generic")
    family = next((str(item.get("family")) for item in verdict.get("family_rules") or () if isinstance(item, dict) and item.get("family")), "")
    detail = family or (subtype if subtype and not subtype.startswith("PUP/") and "Payload" not in subtype
                        and not _DUAL.search(subtype) else "")
    return "PUP/HackTool-{0} (dual-use){1}".format(kind, " - " + detail if detail else "")


def _decided(verdict: Dict[str, Any], evidence: List[tuple], strict: bool = False) -> Optional[tuple]:
    """(final, reason, what decided it) for a SUSPICIOUS file from its behaviour categories, or None (nothing fits).
    ``strict`` (a file the engine called LEGITIMATE): only behaviour no legitimate program has, and PUP behaviour."""
    cats = {str(item) for item in verdict.get("categories") or ()}
    top = "; ".join(text for _weight, text in evidence[:3])
    subtype = str(verdict.get("subtype") or "")
    alone = sorted(cats & (HARM_ONLY if strict else MALICIOUS_ALONE))
    pair = None if strict else next((sorted(item) for item in MALICIOUS_PAIRS if item <= cats), None)
    if alone or pair:
        chain = ", ".join(alone or pair)
        return MALWARE, "{0}{1} (behaviour: {2})".format(subtype + ": " if subtype and subtype != "Payload not visible" else "",
                                                          top or "malicious behaviour", chain), chain
    pup = sorted(item for item in cats if item.startswith(PUP_PREFIX))
    if pup:
        return PUP, "{0} (behaviour: {1})".format(top or "potentially unwanted behaviour", ", ".join(pup)), ", ".join(pup)
    return None


#: behaviour the engine looks for, with the evidence categories that stand for it
CHECKED_BEHAVIOUR = (("credential theft", {"credential_theft"}), ("keylogging", {"keylogging"}),
                     ("remote control / backdoor", {"remote_control", "c2"}), ("process injection", {"injection"}),
                     ("persistence", {"persistence"}), ("ransomware / file encryption", {"ransomware"}),
                     ("file infection", {"file_infector"}), ("download-and-execute", {"download_execute", "raw_ip_downloader"}),
                     ("anti-analysis", {"anti_analysis", "anti_debug", "evasion", "evasive_code"}))


def _functionality(verdict: Dict[str, Any]) -> str:
    """The "what it does" paragraph (older cases stored a list of lines)."""
    value = verdict.get("functionality")
    return "; ".join(map(str, value)) if isinstance(value, list) else str(value or "")


def _join(items: List[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " or " + items[-1]


def justify(verdict: Dict[str, Any], facts: Dict[str, Any], image: Optional[Dict[str, Any]] = None) -> List[str]:
    """Why a file is CLEAN: what was examined and what was found, one checkable line each."""
    lines: List[str] = []
    if _functionality(verdict):
        lines.append(_functionality(verdict) + " None of this is harmful behaviour (checked below).")
    if image is not None:
        lines.append("Packed: unpacked ({0}); the unpacked program (child case {1}) was analysed in full and is clean, "
                     "with its own justification there.".format(image.get("via") or "static unpack",
                                                                           str(image.get("sha256") or "")[:12]))
    total, author = int(verdict.get("total_functions") or 0), int(verdict.get("author_functions") or 0)
    checks: List[str] = []
    if total:
        checks.append("{0} of {1} functions are its own code and were read ({2})".format(author, total, verdict.get("language") or "unknown language"))
    elif (verdict.get("dotnet") or {}).get("code_visible"):
        checks.append("its .NET code was decompiled and read")
    rules = verdict.get("family_rules") or []
    checks.append("no YARA or family rule matched" if not rules else "only these rules matched: " + ", ".join(
        str(item.get("rule")) for item in rules[:4] if isinstance(item, dict)))
    layers = facts.get("layers") or {}
    if isinstance(layers, dict) and layers.get("layers") is not None:
        hidden = len(layers.get("final_payloads") or []) + len(layers.get("hidden_indicators") or [])
        checks.append("no hidden payload in {0} layer(s)".format(layers.get("layers")) if not hidden else
                      "{0} hidden item(s) in {1} layer(s), all checked".format(hidden, layers.get("layers")))
    packing = verdict.get("packing_indicators") or []
    checks.append("the code is not packed or encrypted" if not packing else "packing signals checked: " + "; ".join(map(str, packing[:2])))
    kids = [item for item in verdict.get("children") or () if isinstance(item, dict)]
    if kids:
        checks.append("{0} embedded file(s) triaged: {1}".format(len(kids), ", ".join(
            "{0} {1}".format(str(item.get("sha256") or "")[:12], item.get("classification") or "?") for item in kids[:4])))
    lines.append("Checked: " + "; ".join(checks) + ".")
    cats = {str(item) for item in verdict.get("categories") or ()}
    absent = [label for label, names in CHECKED_BEHAVIOUR if not names & cats]
    present = [label for label, names in CHECKED_BEHAVIOUR if names & cats]
    if absent:
        lines.append("No evidence of " + _join(absent) + "." + (" Weak signs of {0} only.".format(_join(present)) if present else ""))
    good = [text for weight, text in weights(verdict.get("mitigating")) if weight < 0]
    weak = [text for weight, text in weights(verdict.get("evidence")) if 0 < weight]
    if good or weak:
        lines.append(" ".join(part for part in (
            "Supports clean: " + "; ".join(good[:3]) + "." if good else "",
            "Judged ordinary (score {0}/100): {1}.".format(verdict.get("score", 0), "; ".join(weak[:2])) if weak else "") if part))
    if verdict.get("ai_cleared"):
        lines.append("AI review of the code (every finding confirmed by the engine): " + str(verdict.get("model_rationale") or "")[:300])
        for item in verdict.get("ai_findings") or []:
            if isinstance(item, dict) and item.get("tag") == "CONFIRMED":
                lines.append("  [CONFIRMED] {0} ({1})".format(item.get("description"), "; ".join(item.get("evidence") or [])[:160]))
    return lines


ENGINE_TO_FINAL = {"MALWARE": MALWARE, "PUP/PUA": PUP, "PUP": PUP, "LEGITIMATE": CLEAN, "SUSPICIOUS-INCONCLUSIVE": INCONCLUSIVE}
_PACKED_WARNINGS = ("not clean: nothing malicious was seen", "the file looks packed", "installer / wrapper")


def _pending_unpack(verdict: Dict[str, Any]) -> str:
    """The known packer whose emulated unpack did not happen (no consent, gate, failure), or ""."""
    unpack = verdict.get("static_unpack") if isinstance(verdict.get("static_unpack"), dict) else {}
    packer = str(unpack.get("packer") or "")
    if not packer or packer in VIRTUALIZERS or str(unpack.get("status") or "").startswith("unpacked"):
        return ""
    if packer == "UPX" and unpack.get("method") not in ("emulated", "dynamic"):
        return ""   # upx -d failed and no emulated fallback was tried: the UPX note already says so
    return packer


def _unpacked_child(verdict: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The child case of a whole-file static unpack that got a verdict, or None."""
    return next((item for item in verdict.get("children") or () if isinstance(item, dict) and item.get("how") == "unpacked"
                 and item.get("classification") and not item.get("error")), None)