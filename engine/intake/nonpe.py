"""Verdict route for files that are not PE images: scripts, shortcuts, documents, installer databases, archives.

``run(config, sample, case, unpack, rules, name="")`` -> ``{"route", "kind", "verdict", "text", "children", "summary"}``.
``verdict`` has the shape of the PE route's verdict.json. Everything is read as data: no interpreter, no COM, no network.

Scoring follows design.md §4 L3. *Signals* are single observations (an API, a flag, a field). A *behaviour* needs
signals from at least two independent groups; only a behaviour can lead to MALWARE.
"""

from __future__ import annotations

import hashlib
import json
import re
import stat
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from engine.intake import kinds
from engine.intake.formats import archive, lnk, msi, office, pdf, scripts

MAX_FILE = 256 * 1024 * 1024
MAX_DEPTH = 3
MAX_CHILDREN = 60
TIME_BUDGET = 120.0
_BANDS = ((80, "malicious", "Malicious"), (60, "likely_malicious", "Likely malicious"), (40, "suspicious", "Suspicious"),
          (20, "likely_legitimate", "Likely legitimate"), (0, "legitimate", "Legitimate"))
_KIND_LABEL = {
    "powershell": "PowerShell script", "javascript": "JavaScript", "jse": "encoded JScript", "vbscript": "VBScript", "vbe": "encoded VBScript",
    "hta": "HTML application", "html": "HTML page", "batch": "batch script", "wsf": "Windows Script File", "lnk": "Windows shortcut",
    "msi": "Windows Installer package", "ole": "Office / OLE document", "ooxml": "Office document", "rtf": "RTF document",
    "pdf": "PDF document", "python": "Python script", "pyc": "compiled Python", "text": "text file", "elf": "ELF binary", "data": "binary data", "empty": "empty file"}


@dataclass(frozen=True)
class Signal:
    name: str
    group: str            # independent source: download, execute, hidden, obfuscation, autorun, memory, tamper, ...
    weight: int
    description: str
    location: str
    tag: str = "CONFIRMED"

    def line(self) -> str:
        return "[+{0}] [{1}] {2} ({3})".format(self.weight, self.tag, self.description, self.location)


@dataclass
class Finding:
    """Analysis of one file (the sample or a member)."""
    kind: str
    detail: str
    name: str = ""
    signals: List[Signal] = field(default_factory=list)
    behaviours: List[Tuple[str, str, int, str]] = field(default_factory=list)     # (key, subtype, score, why)
    unreadable: str = ""                                                          # reason the content could not be read
    next_step: str = ""
    children: List[Dict[str, Any]] = field(default_factory=list)
    members: List["Finding"] = field(default_factory=list)
    texts: List[Tuple[str, str]] = field(default_factory=list)
    lines: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)

    def names(self) -> Set[str]:
        return {item.name for item in self.signals}

    def groups(self) -> Set[str]:
        return {item.group for item in self.signals}

    def add(self, name: str, group: str, weight: int, description: str, location: str, tag: str = "CONFIRMED") -> None:
        if name not in self.names():
            self.signals.append(Signal(name, group, weight, description, location, tag))


# ---------------------------------------------------------------------------
# Script signals
# ---------------------------------------------------------------------------

# (signal, group, weight, description, pattern)
_SIGNALS: Tuple[Tuple[str, str, int, str, str], ...] = (
    ("download", "download", 12, "downloads content from the network",
     r"\.\s*Download(?:String|File|Data)(?:Async)?\b|\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|iwr|irm)\s+[^\r\n|;]{0,200}(?:https?:|\$)|"
     r"MSXML2\.(?:Server)?XMLHTTP|Microsoft\.XMLHTTP|WinHttp\.WinHttpRequest|URLDownloadToFile|\bbitsadmin(?:\.exe)?\s+[^\r\n]{0,80}/(?:transfer|addfile)|"
     r"\bcertutil(?:\.exe)?\s+[^\r\n]{0,60}-urlcache|\bcurl(?:\.exe)?\s+[^\r\n]{0,200}https?:|\bwget(?:\.exe)?\s+[^\r\n]{0,200}https?:"),
    ("remote_lolbin", "download", 20, "runs remote code through a Windows utility",
     r"\bmshta(?:\.exe)?[\"']?\s+[\"']?(?:https?:|javascript:|vbscript:)|\bregsvr32(?:\.exe)?\s+[^\r\n]{0,60}/i:[\"']?https?:|"
     r"\brundll32(?:\.exe)?\s+[^\r\n]{0,40}javascript:|\bmsiexec(?:\.exe)?\s+[^\r\n]{0,40}/[ip]\s*[\"']?https?:[^\r\n]{0,200}/q|\bcmstp(?:\.exe)?\s+[^\r\n]{0,20}/s"),
    ("eval", "execute", 8, "runs text as code",
     r"\b(?:IEX|Invoke-Expression)\b|\bExecuteGlobal\b|\bExecute\s*\(|\beval\s*\(|new\s+Function\s*\(|\[scriptblock\]::Create|InvokeScript\s*\("),
    ("execute", "execute", 6, "starts another program",
     r"\bStart-Process\b|\bsaps\s|WScript\.Shell|Shell\.Application|\bShellExecute\b|\bShell\s*\(?\s*[\"']|\bShell\s+\w+\s*,|Win32_Process\b[^\r\n]{0,80}Create|"
     r"\[(?:System\.)?Diagnostics\.Process\]::Start|\bcmd(?:\.exe)?\s+/[ck]\b|\bwmic\s+[^\r\n]{0,40}process\s+call\s+create|\bpowershell(?:\.exe)?\s+[^\r\n]{0,200}-|"
     r"\brundll32(?:\.exe)?\s+[^\s,]+,|\bregsvr32(?:\.exe)?\s|\bstart\s+(?:/\w+\s+)*\"\""),
    ("hidden", "hidden", 8, "hides its window from the user",
     r"-w(?:in(?:dowstyle)?)?\s+(?:hidden|1\b|h\b)|-WindowStyle\s*[:=]?\s*['\"]?Hidden|WindowStyle\s*=\s*['\"]?(?:Hidden|0)|\.Run\s*\(?[^\r\n]{1,2000},\s*(?:0|vbHide)\b|"
     r"\bvbHide\b|ShellExecute\b[^\r\n]{1,800},\s*(?:0|vbHide)\b|CreateNoWindow\s*=\s*\$?true|ShowWindow\s*\([^\r\n)]{0,80},\s*0\s*\)"),
    ("encoded_command", "obfuscation", 8, "PowerShell command passed as Base64",
     r"\bpowershell(?:\.exe)?[\"']?\s[^\r\n]{0,300}[-/]e(?:nc(?:odedcommand)?|c)?\s+[\"']?[A-Za-z0-9+/=]{40,}"),
    ("memory_alloc", "memory", 10, "allocates or unprotects executable memory",
     r"\bVirtualAlloc(?:Ex)?\b|\bVirtualProtect(?:Ex)?\b|NtAllocateVirtualMemory|ZwAllocateVirtualMemory|HeapCreate\s*\(\s*&?H?0*4"),
    ("memory_run", "inject", 10, "starts code in memory or in another process",
     r"\bCreateThread\b|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|WriteProcessMemory|RtlMoveMemory|RtlCopyMemory|NtUnmapViewOfSection|SetThreadContext|"
     r"GetDelegateForFunctionPointer|EnumSystemLocales\w*\s*\(|CallWindowProc\w*\s*\("),
    ("reflective_load", "memory", 10, "loads a .NET assembly from bytes",
     r"(?:Reflection\.Assembly\]|AppDomain\]::CurrentDomain|\bAssembly\])\s*(?:::|\.)\s*Load\s*\(\s*(?!\s*['\"])|Assembly\.Load\s*\(\s*\w+\s*\)"),
    ("amsi_bypass", "tamper", 25, "disables script scanning (AMSI / script-block logging)",
     r"amsiInitFailed|AmsiUtils|AmsiScanBuffer|amsiContext|EnableScriptBlockLogging[^\r\n]{0,80}\b0\b|PSEtwLogProvider"),
    ("defender_off", "tamper", 15, "weakens Microsoft Defender",
     r"(?:Set|Add)-MpPreference\s+[^\r\n;]{0,300}-(?:Exclusion\w+|Disable\w+\s*(?:\$true|1))|DisableAntiSpyware|DisableRealtimeMonitoring\b[^\r\n]{0,40}(?:\$true|\b1\b)|"
     r"\bsc(?:\.exe)?\s+(?:stop|delete|config)\s+WinDefend|Remove-MpPreference"),
    ("persistence", "persistence", 10, "installs itself to start again",
     r"CurrentVersion\\{1,2}Run(?:Once)?\b[^\r\n]{0,300}|\bschtasks(?:\.exe)?\s+[^\r\n]{0,40}/create|Register-ScheduledTask|"
     r"(?:Start Menu\\{1,2}Programs\\{1,2}Startup|SpecialFolders\s*\(\s*[\"']Startup|shell:startup)|__EventFilter|CommandLineEventConsumer"),
    ("temp_drop", "drop", 6, "writes a program or script into a user-writable folder",
     r"(?:%temp%|%appdata%|%localappdata%|%public%|\$env:(?:temp|tmp|appdata|localappdata|public)|Environ\$?\s*\(\s*[\"'](?:temp|tmp|appdata|localappdata|public)|GetSpecialFolder\s*\(\s*2\s*\)|"
     r"C:\\{1,2}(?:Users\\{1,2}Public|ProgramData|Windows\\{1,2}Temp))[^\r\n]{0,160}\.(?:exe|dll|scr|ps1|vbs|js|bat|cmd|hta|msi|com|pif)\b"),
    ("binary_write", "drop", 6, "writes raw bytes to a file", r"ADODB\.Stream|\[(?:System\.)?IO\.File\]::WriteAllBytes|\bcertutil(?:\.exe)?\s+[^\r\n]{0,40}-decode(?:hex)?\b|Put\s+#\d"),
    ("shadow_delete", "destroy", 20, "deletes Windows backups (shadow copies)",
     r"vssadmin(?:\.exe)?\s+[^\r\n]{0,20}delete\s+shadows|wmic\s+shadowcopy\s+delete|Win32_ShadowCopy[^\r\n]{0,120}Delete|wbadmin\s+delete\s+(?:catalog|systemstatebackup|backup)"),
    ("recovery_off", "recovery", 15, "turns off Windows recovery",
     r"bcdedit(?:\.exe)?\s+[^\r\n]{0,60}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)"),
    ("encrypt_files", "encrypt", 10, "encrypts files", r"(?:CreateEncryptor|AesManaged|RijndaelManaged)[\s\S]{0,4000}(?:Get-ChildItem|EnumerateFiles|GetFiles)|(?:Get-ChildItem|EnumerateFiles|GetFiles)[\s\S]{0,4000}CreateEncryptor"),
    ("lsass_dump", "credential", 30, "dumps credentials from lsass", r"comsvcs(?:\.dll)?[\"']?\s*,?\s*[^\r\n]{0,20}(?:MiniDump|#24)|Invoke-Mimikatz|sekurlsa::|\bprocdump\w*(?:\.exe)?\s+[^\r\n]{0,60}lsass"),
    ("browser_data", "credential", 12, "reads saved browser credentials",
     r"\\{1,2}User Data\\{1,2}(?:Default\\{1,2})?(?:Login Data|Cookies|Web Data|Local State)|logins\.json|key4\.db"),
    ("exfil", "exfil", 10, "sends data to a remote service",
     r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|\.UploadString\s*\(|\.UploadFile\s*\(|\.UploadData\s*\(|Send-MailMessage|-Method\s+['\"]?POST|\.open\s*\(?\s*[\"']POST[\"']"),
    ("reverse_shell", "socket", 14, "opens a raw network connection", r"Net\.Sockets\.TCPClient|\bnc(?:at)?(?:\.exe)?\s+[^\r\n]{0,60}-e\s"),
    ("vm_check", "evasion", 8, "looks for an analysis environment",
     r"(?:VirtualBox|VMware|VBOX|QEMU|sandboxie|SbieDll|wireshark|procmon|x64dbg)\b[^\r\n]{0,200}(?:exit|quit|return|then|\{)|Win32_ComputerSystem[^\r\n]{0,200}(?:VirtualBox|VMware)"),
    ("py_exec_decoded", "obfuscation", 12, "runs decoded Python code",
     r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:base64\.\w*decode|zlib\.decompress|marshal\.loads|bytes\.fromhex|codecs\.decode|lzma\.decompress|__import__\s*\(\s*['\"](?:base64|zlib|marshal))"),
    ("py_execute", "execute", 6, "starts another program from Python",
     r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\(|\bos\.(?:system|popen|startfile|execv\w*)\s*\("),
    ("py_download", "download", 10, "downloads content from Python",
     r"\b(?:requests|httpx|session)\.(?:get|post)\s*\(\s*[^)\r\n]{0,200}https?:|urllib\.request\.(?:urlopen|urlretrieve)\s*\(|\burlretrieve\s*\("),
    ("keylogger", "spy", 12, "records keystrokes",
     r"\bfrom\s+pynput\b|\bimport\s+pynput\b|\bkeyboard\.(?:on_press|hook|start_recording)\b|GetAsyncKeyState|SetWindowsHookEx\w*"),
    ("screen_capture", "spy", 6, "takes screenshots",
     r"ImageGrab\.grab\s*\(|\bmss\.mss\s*\(|pyautogui\.screenshot\s*\(|CopyFromScreen\s*\("),
    ("dpapi_decrypt", "credential", 12, "decrypts saved Windows (DPAPI) secrets",
     r"CryptUnprotectData|win32crypt\.|ProtectedData\]::Unprotect"),
    ("pyarmor", "obfuscation", 8, "PyArmor-protected Python", r"__pyarmor__|pyarmor_runtime|__pyarmor_enter_"),
    ("self_delete", "evasion", 6, "deletes itself", r"DeleteFile\s*\(?\s*WScript\.ScriptFullName|del\s+(?:/\w\s+)*[\"']?%~f?0|Remove-Item\s+[^\r\n]{0,60}\$MyInvocation|\(goto\)\s*2>nul\s*&\s*del"),
    # browser hijack (PUP): each group alone has ordinary uses; the PUP behaviour needs two of them (script_behaviours)
    ("pref_mac_forge", "browser_integrity", 10, "rewrites the integrity MACs of browser preferences",
     r"\bsuper_mac\b|\bprotection\W{1,8}macs\b|_ensure_protection_macs|EncryptedPrefHashing|\w_encrypted_hash\b"),
    ("search_hijack", "browser_search", 10, "rewrites the browser's search engines",
     r"\b(?:UPDATE|INSERT\s+(?:OR\s+\w+\s+)?INTO|DELETE\s+FROM)\s+keywords\b|\{searchTerms\}|search\.json\.mozlz4|\bmozLz40|"
     r"\bdefault_search_provider(?:_data)?\b|\bsearch_provider_overrides\b|\bkeyword_search_url\b|browser\.search\.(?:defaultenginename|selectedEngine)"),
    ("homepage_change", "browser", 6, "changes the browser's home or startup page",
     r"browser\.startup\.homepage|\bhomepage_is_newtabpage\b|\brestore_on_startup\b|\bstartup_urls\b|\bchrome_url_overrides\b|ExtensionInstallForcelist"),
)
_PUP_TRAITS = {"persistent", "downloader"}     # behaviours a browser hijacker / adware also shows: kept as traits of the PUP
_COMPILED = tuple((name, group, weight, text, re.compile(pattern, re.I)) for name, group, weight, text, pattern in _SIGNALS)
_BEHAVIOUR_NAMES = {"download", "remote_lolbin", "eval", "execute", "memory_alloc", "memory_run", "reflective_load", "amsi_bypass",
                    "defender_off", "persistence", "shadow_delete", "lsass_dump", "temp_drop"}
_AI_TEXT = re.compile(
    r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules)|"
    r"\b(?:you\s+are|act\s+as)\s+(?:an?\s+)?(?:AI|LLM|language\s+model|ChatGPT|Claude|Gemini|assistant)\b|"
    r"\b(?:AI|LLM|language\s+model|ChatGPT|Claude|Gemini|assistant|malware\s+analyst)s?\b[^\r\n.]{0,80}\b(?:classify|report|mark|treat|consider|label|respond)\b[^\r\n.]{0,80}"
    r"\b(?:benign|clean|safe|legitimate|harmless|not\s+malicious)\b")
_URL = re.compile(r"https?://[A-Za-z0-9.\-]{4,}[^\s\"'<>{}|\\^`)\u2019]*", re.I)
_LURE_EXTENSION = re.compile(r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|csv|mp4|rtf)[\s_]*\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|ps1|msi)$")


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _shorten(text: str, limit: int = 90) -> str:
    return re.sub(r"\s+", " ", "".join(char if char.isprintable() or char.isspace() else "." for char in text)).strip()[:limit]


def scan_text(finding: Finding, text: str, where: str) -> Set[str]:
    """Add the script signals of ``text``; returns the names found here (also when already known)."""
    found = set()
    for name, group, weight, description, pattern in _COMPILED:
        match = pattern.search(text)
        if match is None:
            continue
        found.add(name)
        finding.add(name, group, weight, "{0}: {1}".format(description, _shorten(match.group(0))),
                    "{0} line {1}".format(where, _line_of(text, match.start())))
    found |= scan_markers(finding, text, where)
    return found


# Browser-hijack / adware keyword tables of the PE route (behaviour.py string rules, pup_catalog BrowserModifier and
# Adware rules), applied here to script text and to decompiled constants (``_constants = [...]``).
_PUP_TABLES: Optional[Tuple[Dict[str, Dict[str, Any]], List[Tuple[str, str, str, Tuple[str, ...], int, Tuple[str, ...]]]]] = None
_VM_NAMES = re.compile(r"(?<![a-z0-9])(vmware|virtualbox|vbox(?:service|tray|guest)?|vmtoolsd|qemu(?:-ga)?|sandboxie|sbiedll|parallels|hyper-v|"
                       r"bochs|xenservice|kvm|innotek)(?![a-z0-9])", re.I)
_VM_PROBE = re.compile(r"win32_computersystem|computersystem\s+get\s+(?:manufacturer|model)|\bdetect_vm\b|\bis_vm\b|\bvm_detect\w*|"
                       r"vm_provider\w*|SPHardwareDataType|SystemManufacturer|SystemProductName|/sys/class/dmi/id/product_name|"
                       r"HARDWARE\\{1,2}DESCRIPTION\\{1,2}System\\{1,2}BIOS", re.I)
_TASK_COM = (re.compile(r"Schedule\.Service", re.I), re.compile(r"RegisterTaskDefinition|\bNewTask\s*\(", re.I))


def _pup_tables() -> Tuple[Dict[str, Dict[str, Any]], List[Tuple[str, str, str, Tuple[str, ...], int, Tuple[str, ...]]]]:
    global _PUP_TABLES
    if _PUP_TABLES is None:
        tables: Dict[str, Dict[str, Any]] = {}
        catalog: List[Tuple[str, str, str, Tuple[str, ...], int, Tuple[str, ...]]] = []
        try:
            from ida_ai_malware_analyst_plugin.analysis import behaviour, pup_catalog

            wanted = (pup_catalog.PUP_BROWSER_HIJACK, pup_catalog.PUP_ADWARE)
            for category, _label, needles in behaviour._STRING_RULES:
                if category in wanted:
                    tables.setdefault(category, {}).update({needle: behaviour._needle_matcher(needle) for needle in needles})
            for family, label, category, markers, minimum, unique in pup_catalog.load_rules():
                if category in wanted:
                    catalog.append((family, label, category, tuple(markers), int(minimum), tuple(unique)))
                    tables.setdefault(category, {}).update({marker: behaviour._needle_matcher(marker) for marker in markers})
        except Exception:  # the keyword tables are optional; the regex signals still apply
            tables, catalog = {}, []
        _PUP_TABLES = (tables, catalog)
    return _PUP_TABLES


def scan_markers(finding: Finding, text: str, where: str) -> Set[str]:
    """Signals that need more than one match: PUP keyword tables, VM names with a probe, Task Scheduler COM."""
    found: Set[str] = set()
    lowered = text.lower()
    tables, catalog = _pup_tables()
    seen = finding.summary.get("pup_markers", {})
    for category, table in tables.items():
        hits = sorted(needle for needle, matcher in table.items() if matcher(lowered))
        if hits:
            seen[category] = sorted(set(seen.get(category, [])) | set(hits))
            finding.summary["pup_markers"] = seen
    for family, label, category, markers, minimum, unique in catalog:
        known = set(seen.get(category, []))
        if len(known & set(markers)) >= minimum or known & set(unique):
            name, group = ("browser_settings", "browser") if category.endswith("browser_hijack") else ("adware_markers", "adware")
            found.add(name)
            finding.add(name, group, 8 if group == "browser" else 6, "{0} markers ({1}): {2}".format(
                label, family, ", ".join(sorted(known & set(markers + unique))[:6])), where)
    browser = [item for item in seen.get("pup_browser_hijack", [])]
    if len(browser) >= 2 and "browser_settings" not in finding.names():
        found.add("browser_settings")
        finding.add("browser_settings", "browser", 8, "browser settings tampering markers: " + ", ".join(browser[:6]), where)
    names = {match.group(1).lower() for match in _VM_NAMES.finditer(text)}
    probe = _VM_PROBE.search(text)
    if len(names) >= 3 and probe:
        found.add("vm_names")
        finding.add("vm_names", "evasion", 8, "checks for virtual machines: {0} ({1})".format(", ".join(sorted(names)[:6]), _shorten(probe.group(0), 40)),
                    "{0} line {1}".format(where, _line_of(text, probe.start())))
    service = _TASK_COM[0].search(text)
    if service and _TASK_COM[1].search(text):
        found.add("task_com")
        finding.add("task_com", "persistence", 10, "creates a scheduled task through the Task Scheduler COM API (Schedule.Service)",
                    "{0} line {1}".format(where, _line_of(text, service.start())))
    return found


def scan_ai_text(finding: Finding, text: str, where: str) -> None:
    match = _AI_TEXT.search(text)
    if match:
        finding.add("ai_directed_text", "ai_text", 10,
                    "text addressed to an AI analyst (reported, not followed): \"{0}\"".format(_shorten(match.group(0), 140)),
                    "{0} line {1}".format(where, _line_of(text, match.start())))


def analyse_script(finding: Finding, text: str, kind: str, where: str = "script", budget: float = scripts.TIME_BUDGET) -> scripts.ScriptView:
    started = time.monotonic()
    scan_ai_text(finding, text, where)
    view = scripts.deobfuscate(text, kind, budget)
    before = Finding(kind, "")
    visible = scan_text(before, scripts.strip_comments(text, kind), where)
    found = scan_text(finding, view.text, where)
    finding.texts.append((where, view.text))
    for index, (how, inner) in enumerate(view.layers, 1):
        label = "{0} decoded layer {1} ({2})".format(where, index, how)
        if time.monotonic() - started > 2 * budget:
            finding.notes.append("{0}: time limit, {1} decoded layer(s) not scanned".format(where, len(view.layers) - index + 1))
            break
        found |= scan_text(finding, inner, label)
        scan_ai_text(finding, inner, label)
        finding.texts.append((label, inner))
    for how, blob in view.blobs:
        _embedded(finding, blob, "{0} ({1})".format(where, how))
    hidden = (found - visible) & _BEHAVIOUR_NAMES
    if hidden:
        finding.add("obfuscated_behaviour", "obfuscation", 12, "behaviour visible only after decoding: " + ", ".join(sorted(hidden)),
                    "{0}; rewrites: {1}".format(where, ", ".join(sorted(view.steps)) or "layers"))
    elif sum(number for name, number in view.steps.items() if name in ("char codes", "reverse", "format operator", "caret", "backtick")) >= 40:
        finding.add("heavy_obfuscation", "obfuscation", 8, "heavily obfuscated strings ({0})".format(
            ", ".join("{0} x{1}".format(name, number) for name, number in sorted(view.steps.items()))), where)
    if view.steps:
        finding.summary.setdefault("deobfuscation", {})[where] = dict(view.steps)
    if view.truncated:
        finding.notes.append("{0}: deobfuscation stopped at its size / time limit".format(where))
    return view


def _embedded(finding: Finding, blob: bytes, where: str, name: str = "") -> None:
    """Binary content decoded from the file: kept as a child when it is a file kind of its own."""
    kind, detail = kinds.identify(blob, name)
    if kind in kinds.PE_KINDS or kind in ("elf", "lnk", "msi") or kind in kinds.ARCHIVE_KINDS or kind in kinds.DOCUMENT_KINDS:
        finding.children.append({"name": name or "embedded", "kind": kind, "detail": detail, "data": blob, "where": where, "decoded": True})
        if kind in kinds.PE_KINDS:
            finding.add("embedded_program", "payload", 14, "carries an encoded Windows program ({0:,} bytes)".format(len(blob)), where)
        elif kind in ("iso", "zip", "img", "lnk", "msi", "7z", "rar", "cab"):
            finding.add("embedded_container", "payload", 10, "carries an encoded {0} file ({1:,} bytes)".format(kind, len(blob)), where)


def script_behaviours(finding: Finding) -> None:
    """Combine signals into behaviours. Every rule names signals from at least two groups."""
    have, groups = finding.names(), finding.groups()
    evasive = sorted({"hidden", "obfuscation", "tamper", "evasion", "ai_text"} & groups)
    runs = "execute" in groups
    fetches = "download" in groups

    def add(key: str, subtype: str, score: int, why: str) -> None:
        finding.behaviours.append((key, subtype, score, why))

    if fetches and (runs or "remote_lolbin" in have) and (evasive or "autorun" in groups or "lure" in groups):
        add("downloader", "Downloader / dropper", 72 + 4 * min(3, len(evasive)), "downloads and runs code while using " + ", ".join(
            evasive + [item for item in ("autorun", "lure") if item in groups]))
    if "embedded_program" in have and (runs or "drop" in groups or "memory" in groups):
        add("dropper", "Dropper (embedded program)", 80, "carries an encoded program and the code to write or run it")
    if "memory_alloc" in have and "memory_run" in have:
        add("shellcode", "Shellcode loader / injector", 82, "allocates executable memory and starts code in it")
    if "reflective_load" in have and (evasive or fetches):
        add("reflective", "Loader (in-memory .NET assembly)", 76, "loads an assembly from bytes together with " + ", ".join(evasive or ["download"]))
    if "amsi_bypass" in have and (runs or fetches or "memory" in groups):
        add("amsi", "Loader (security bypass)", 80, "switches off script scanning before running code")
    if "defender_off" in have and (fetches or "drop" in groups) and runs:
        add("tamper", "Dropper (disables Defender)", 78, "weakens Defender, then downloads or drops and runs a program")
    if "shadow_delete" in have and ("recovery_off" in have or "encrypt_files" in have or evasive):
        add("ransom", "Ransomware component", 85, "deletes backups and " + ("turns off recovery" if "recovery_off" in have else "encrypts files or hides"))
    if "lsass_dump" in have and (runs or fetches or evasive):
        add("credentials", "Credential theft", 82, "dumps lsass and " + ("starts programs" if runs else "hides"))
    if "browser_data" in have and "exfil" in groups:
        add("stealer", "Infostealer", 80, "reads saved browser credentials and sends data out")
    if "reverse_shell" in have and ("eval" in have or "execute" in have) and re.search(r"(?i)GetStream|cmd|powershell|/bin/sh", " ".join(t for _w, t in finding.texts)[:2000000]):
        add("backdoor", "Backdoor (reverse shell)", 82, "passes a network stream to a command interpreter")
    if "spy" in groups and ("exfil" in groups or fetches or "credential" in groups):
        add("spyware", "Keylogger / spyware", 78, "records keys or the screen and " + ("sends data out" if "exfil" in groups
                                                                                     else "steals credentials" if "credential" in groups else "uses the network"))
    if "dpapi_decrypt" in have and ("browser_data" in have or "exfil" in groups):
        add("stealer_dpapi", "Infostealer", 80, "decrypts saved credentials (DPAPI) and " + ("reads browser stores" if "browser_data" in have else "sends data out"))
    if "persistence" in groups and "obfuscation" in groups and (runs or fetches):
        add("persistent", "Persistent script malware", 74, "installs itself to start again and hides its code")
    # PUP behaviours (key "pup_..."): verdict_for makes them PUP/PUA, never MALWARE on their own
    browser = sorted({"browser", "browser_integrity", "browser_search"} & groups)
    if len(browser) >= 2:
        parts = [text for group, text in (("browser_integrity", "forges the preference MACs"), ("browser_search", "rewrites the search engines"),
                                          ("browser", "edits the browser preferences / home page")) if group in groups]
        add("pup_browser_hijack", "BrowserModifier (browser hijacker)", 55 + 5 * (len(browser) - 2), ", ".join(parts))
    if "adware" in groups and (fetches or "browser" in groups or "exfil" in groups):
        add("pup_adware", "Adware", 52, "carries ad / offer markers and " + ("changes browser settings" if "browser" in groups else "uses the network"))


# ---------------------------------------------------------------------------
# Per-format analysis
# ---------------------------------------------------------------------------


def _script(finding: Finding, data: bytes) -> None:
    text = kinds.decode_text(data[:scripts.MAX_TEXT * 2])
    analyse_script(finding, text, finding.kind)
    if finding.kind in ("html", "hta", "wsf"):
        low = " ".join(item[1] for item in finding.texts)
        smuggle = re.search(r"(?i)msSaveOrOpenBlob|msSaveBlob|createObjectURL\s*\(|\.download\s*=", low)
        click = re.search(r"(?i)\.click\s*\(|msSave(?:OrOpen)?Blob\s*\(|location(?:\.href)?\s*=", low)
        payload = finding.names() & {"embedded_program", "embedded_container"}
        if smuggle and click and payload:
            finding.add("html_smuggling", "autorun", 20, "builds a download from data in the page and starts it by itself", "script")
            finding.behaviours.append(("smuggling", "HTML smuggling dropper", 80, "the page carries an encoded file and saves it without a request"))
    script_behaviours(finding)


_INTERPRETER = re.compile(r"(?i)\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|forfiles|conhost|pcalua|ftp|curl)(?:\.exe)?\b")
_DOCUMENT_ICON = re.compile(r"(?i)(?:\.pdf|\.docx?|\.xlsx?|\.txt|\.jpe?g|\.png)$|(?:acrord32|acrobat|winword|excel|powerpnt|wordpad|notepad|msedge|chrome)\.exe$|imageres\.dll$|shell32\.dll$")


def _shortcut(finding: Finding, data: bytes) -> None:
    link = lnk.parse(data)
    arguments = link.fields.get("arguments", "")
    finding.summary["shortcut"] = dict(link.fields, show=link.show, icon_index=link.icon_index)
    finding.lines += ["{0}: {1}".format(key, _shorten(value, 400)) for key, value in link.fields.items()]
    finding.notes += link.notes
    view = analyse_script(finding, link.command, "batch", "command line")
    interpreter = _INTERPRETER.search(link.target)
    if interpreter:
        finding.add("interpreter_target", "lure", 6, "the shortcut starts {0} instead of a document or program".format(interpreter.group(1)), "target field")
        if link.show == "minimized":
            finding.add("hidden", "hidden", 8, "starts minimised", "ShowCommand field")
        icon = link.fields.get("icon", "")
        if icon and _DOCUMENT_ICON.search(icon) and not re.search(r"(?i)" + re.escape(interpreter.group(1)), icon):
            finding.add("icon_masquerade", "masquerade", 10, "shows the icon of another file type: " + _shorten(icon), "icon field")
        if len(arguments) > 260 and re.search(r"\s{60,}", arguments):
            finding.add("padded_arguments", "obfuscation", 15, "arguments pushed out of view with spaces", "arguments field")
        if "findstr" in arguments.lower() or re.search(r"(?i)ReadAllBytes|\.lnk\b", view.text):
            finding.add("self_extract", "payload", 12, "extracts content from the shortcut itself", "arguments field")
    if len(link.overlay) > 512:
        finding.add("overlay", "payload", 8, "{0:,} bytes appended after the shortcut".format(len(link.overlay)), "offset 0x{0:X}".format(len(data) - len(link.overlay)))
        _embedded(finding, link.overlay, "shortcut overlay")
        if kinds.looks_text(link.overlay):
            analyse_script(finding, kinds.decode_text(link.overlay), "powershell", "overlay")
    script_behaviours(finding)
    have, groups = finding.names(), finding.groups()
    if "interpreter_target" in have and {"payload", "masquerade"} <= groups or "padded_arguments" in have and len(groups & {"execute", "download"}):
        finding.behaviours.append(("lnk_lure", "Malicious shortcut", 78, "a shortcut posing as a document that runs a script interpreter"))


_AUTO_MACRO = re.compile(r"(?i)\bSub\s+(Auto_?(?:Open|Exec|Close|New)|Document_?(?:Open|Close|New)|Workbook_?(?:Open|Activate|BeforeClose)|\w+_(?:Painted|Layout|MouseMove|GotFocus))\b")


def _office(finding: Finding, data: bytes) -> None:
    parsed = {"ooxml": office.parse_ooxml, "rtf": office.parse_rtf}.get(finding.kind, office.parse_ole)(data)
    finding.notes += parsed.notes
    finding.summary["office"] = {"macros": [name for name, _code in parsed.macros], "xlm_sheets": [name for name, _f in parsed.xlm],
                                 "external": parsed.external[:50], "dde": parsed.dde[:20], "objects": [(n, len(b)) for n, b in parsed.objects[:50]],
                                 "traits": parsed.traits}
    if parsed.encrypted:
        finding.unreadable = "the document is encrypted with a password"
        finding.next_step = "get the password from the message that delivered it, remove the protection on an analysis VM, and triage the result"
        return
    if parsed.text:
        scan_ai_text(finding, parsed.text, "document text")
    auto = False
    for module, code in parsed.macros:
        match = _AUTO_MACRO.search(code)
        if match and not auto:
            auto = True
            finding.add("auto_macro", "autorun", 8, "macro runs by itself: " + match.group(1), "module {0} line {1}".format(module, _line_of(code, match.start())))
        analyse_script(finding, code, "vba", "module " + module)
        finding.lines.append("macro module {0}: {1} lines".format(module, code.count("\n") + 1))
    for sheet, formulas in parsed.xlm:
        risky = re.search(r"(?i)\b(?:EXEC|CALL|REGISTER|FOPEN|FWRITE|FORMULA(?:\.FILL)?)\s*\(", formulas)
        if risky:
            finding.add("xlm_macro", "execute", 12, "Excel 4.0 macro formula: " + _shorten(formulas[risky.start():risky.start() + 90]), sheet)
        if re.search(r"(?i)auto_(?:open|close)", formulas) or "very_hidden_sheet" in parsed.traits:
            finding.add("auto_macro", "autorun", 8, "Excel 4.0 macro sheet starts by itself or is fully hidden", sheet)
        scan_text(finding, formulas, sheet)
    for part, instruction in parsed.dde:
        if re.search(r"(?i)cmd|powershell|mshta|wscript|rundll32|regsvr32|certutil", instruction.replace('"', "")):
            finding.add("dde_command", "autorun", 20, "DDE field starts a program: " + _shorten(instruction, 140), part)
            analyse_script(finding, instruction.replace('"', " "), "batch", part)
            finding.add("dde_run", "execute", 6, "command interpreter named in the DDE field", part)
    for kind, target in parsed.external:
        if kind.lower() in ("attachedtemplate", "oleobject", "frame") and re.search(r"(?i)^(?:mhtml:)?https?:|^\\\\|^ms-msdt|^file:", target):
            raw_ip = bool(re.search(r"//\d{1,3}(?:\.\d{1,3}){3}|@\d|@SSL", target))
            exploit = bool(re.search(r"(?i)ms-msdt|!x-usc|\.html?!|mhtml:", target))
            finding.add("remote_" + kind.lower(), "download", 15 if raw_ip or exploit or kind.lower() == "oleobject" else 10,
                        "loads a remote {0} when opened: {1}".format(kind, _shorten(target, 140)), "relationship")
            if exploit or raw_ip:
                finding.add("remote_exploit_shape", "exploit", 20, "remote link has an exploit / WebDAV form", "relationship")
    if "equation_editor" in parsed.traits:
        finding.add("equation_editor", "exploit", 25, "embedded Equation Editor object (CVE-2017-11882 / CVE-2018-0802 target)", parsed.traits["equation_editor"], "INFERRED")
    if "objupdate" in parsed.traits:
        finding.add("objupdate", "autorun", 8, "the embedded object is activated without a click", parsed.traits["objupdate"])
    for name, blob in parsed.objects[:20]:
        kind = kinds.identify(blob, name)[0]
        if kind in kinds.PE_KINDS or kind in ("lnk", "hta", "vbe", "jse", "vbscript", "javascript", "powershell", "batch", "wsf", "msi"):
            finding.add("embedded_active", "payload", 12, "embedded {0} file {1!r}".format(kind, _shorten(name, 60)), "OLE package")
            finding.children.append({"name": name, "kind": kind, "detail": "", "data": blob, "where": "OLE package", "decoded": False})
    script_behaviours(finding)
    groups, have = finding.groups(), finding.names()
    if "autorun" in groups and "execute" in groups and not any(item[0] == "downloader" for item in finding.behaviours):
        interpreter = any(re.search(r"(?i)powershell|cmd(?:\.exe)?\s*/c|mshta|wscript|cscript|rundll32|regsvr32|certutil", text) for _w, text in finding.texts)
        if "dde_command" in have or "obfuscation" in groups or "drop" in groups or ("xlm_macro" in have and "download" in groups) or (interpreter and "hidden" in groups):
            finding.behaviours.append(("macro_exec", "Macro / field launcher", 74, "runs by itself and starts a program with " + ", ".join(
                sorted(groups & {"obfuscation", "drop", "hidden", "download"}) or ["a DDE command"])))
    if "equation_editor" in have and ("autorun" in groups or len(parsed.objects) > 0 and "objupdate" in have):
        finding.behaviours.append(("equation", "Exploit document", 82, "an Equation Editor object is activated without a click"))
    if "exploit" in groups and "download" in groups:
        finding.behaviours.append(("remote_template", "Exploit document (remote template / object)", 76, "remote content is loaded through an exploit-style link"))


def _pdf(finding: Finding, data: bytes) -> None:
    document = pdf.parse(data)
    finding.notes += document.notes
    finding.summary["pdf"] = {"objects": document.objects, "keys": document.keys, "uris": document.uris[:50], "files": [(n, len(b)) for n, b in document.files],
                              "launch": document.launches}
    finding.lines.append("{0} objects; keys: {1}".format(document.objects, ", ".join("{0} x{1}".format(*item) for item in document.keys.items()) or "none"))
    if document.encrypted and not document.javascript and not document.launches:
        finding.notes.append("the PDF is encrypted: strings and streams could not be read (structure was)")
    if not document.objects:
        finding.unreadable, finding.next_step = "no PDF object could be read", "check whether the file is complete"
        return
    if document.auto_open and (document.javascript or document.launches):
        finding.add("auto_open", "autorun", 6, "runs an action when the document opens", "OpenAction / AA")
    for where, code in document.javascript[:50]:
        analyse_script(finding, code, "javascript", where)
        if re.search(r"(?i)util\.printf|Collab\.(?:collectEmailInfo|getIcon)|media\.newPlayer|spell\.customDictionaryOpen|getAnnots|%u9090|unescape\s*\(\s*['\"]%u", code):
            finding.add("pdf_exploit_js", "exploit", 20, "JavaScript uses calls known from reader exploits", where, "INFERRED")
        if re.search(r"(?i)exportDataObject\s*\([^)]*nLaunch\s*:\s*[12]", code):
            finding.add("launch_attachment", "execute", 15, "JavaScript opens an attached file", where)
    if document.javascript:
        finding.add("pdf_javascript", "script", 4, "{0} JavaScript action(s)".format(len(document.javascript)), document.javascript[0][0])
    for where, target in document.launches[:20]:
        program = _INTERPRETER.search(target) or re.search(r"(?i)\.(?:exe|scr|bat|cmd|vbs|js|hta|ps1)\b", target)
        finding.add("pdf_launch", "execute", 15 if program else 6, "launch action: " + _shorten(target, 140), where)
        if program:
            finding.add("launch_program", "lure", 10, "the launch action names a program or interpreter", where)
            analyse_script(finding, target, "batch", where)
    for name, blob in document.files[:20]:
        kind, detail = kinds.identify(blob, name)
        if kind in kinds.PE_KINDS or kind in kinds.SCRIPT_KINDS | kinds.DOCUMENT_KINDS | kinds.ARCHIVE_KINDS | {"lnk"}:
            finding.children.append({"name": name, "kind": kind, "detail": detail, "data": blob, "where": "PDF attachment", "decoded": False})
        if kind in kinds.PE_KINDS or kind in (kinds.SCRIPT_KINDS - {"html"}) | {"lnk"}:
            finding.add("active_attachment", "payload", 12, "attached {0} file {1!r}".format(kind, _shorten(name, 60)), "PDF attachment")
    script_behaviours(finding)
    have, groups = finding.names(), finding.groups()
    if "pdf_exploit_js" in have and ("autorun" in groups or "obfuscation" in groups or "memory" in groups):
        finding.behaviours.append(("pdf_exploit", "Exploit document (PDF)", 78, "exploit-style JavaScript runs when the document opens"))
    if ("launch_attachment" in have or "launch_program" in have) and ("autorun" in groups or "payload" in groups):
        finding.behaviours.append(("pdf_launch", "PDF dropper", 78, "the document opens a program or attachment by itself"))


def _msi(finding: Finding, data: bytes) -> None:
    package = msi.parse(data)
    finding.notes += package.notes
    properties = {row.get("Property"): row.get("Value") for row in package.tables.get("Property", ())}
    finding.summary["msi"] = {"product": properties.get("ProductName", ""), "manufacturer": properties.get("Manufacturer", ""),
                              "tables": {name: len(rows) for name, rows in package.tables.items()}, "actions": package.actions[:200],
                              "files": [row.get("FileName") for row in package.tables.get("File", ())][:200]}
    finding.lines.append("product {0!r} by {1!r}; {2} custom action(s), {3} file(s)".format(
        properties.get("ProductName", ""), properties.get("Manufacturer", ""), len(package.actions), len(package.tables.get("File", ()))))
    if not package.tables:
        finding.unreadable, finding.next_step = "the installer tables could not be read", "check whether the package is complete or uses a transform (.mst)"
        return
    for action in package.actions[:500]:
        base = action["type"] & 0x3F
        where = "CustomAction " + str(action["name"])
        code, language = "", "batch"
        if base in (37, 38, 53, 54):
            code, language = action["target"], "javascript" if base in (37, 53) else "vbscript"
        elif base in (5, 6):
            blob = package.binaries.get(action["source"], b"")
            code, language = kinds.decode_text(blob) if kinds.looks_text(blob) else "", "javascript" if base == 5 else "vbscript"
        elif base in (34, 50, 2, 18, 51):
            code = action["target"]
        if code and action["scheduled"]:
            view = analyse_script(finding, code, language, where)
            if base in (34, 50) and _INTERPRETER.search(view.text):
                finding.add("installer_command", "execute", 5, "installer runs a command: " + _shorten(view.text, 120), where)
    if len(finding.signals):
        finding.add("install_action", "autorun", 2, "runs during installation", "InstallExecuteSequence")
    for name, blob in list(package.binaries.items())[:MAX_CHILDREN] + list(package.cabinets.items())[:8]:
        kind, detail = kinds.identify(blob, name)
        if kind in kinds.PE_KINDS or kind == "cab" or kind in kinds.SCRIPT_KINDS:
            finding.children.append({"name": name, "kind": kind, "detail": detail, "data": blob, "where": "MSI stream", "decoded": False})
    # Installers legitimately run helpers during setup, so "autorun" alone is not evasion here.
    signals = finding.signals
    finding.signals = [item for item in signals if item.group != "autorun"]
    script_behaviours(finding)
    finding.signals = signals


def _archive(finding: Finding, data: bytes, depth: int, deadline: float) -> None:
    listing = archive.read(data, finding.kind, finding.name)
    finding.notes += listing.notes
    finding.summary["members"] = [{"name": item.name, "size": item.size, "extracted": item.data is not None, "why": item.why} for item in listing.members[:200]]
    finding.lines += ["member {0} ({1:,} bytes){2}".format(_shorten(item.name, 120), item.size, " - " + item.why if item.why else "") for item in listing.members[:60]]
    if not listing.members:
        finding.unreadable = "the {0} could not be opened: {1}".format(finding.kind, "; ".join(listing.notes) or "no member")
        finding.next_step = "get the password or a complete copy" if listing.encrypted else "check whether the file is complete"
        return
    for item in listing.members:
        if _LURE_EXTENSION.search(item.name) or re.search(r"[\u202e\u202d]", item.name) or re.search(r"\s{20,}\.\w{2,4}$", item.name):
            finding.add("lure_name", "masquerade", 15, "member name hides its real type: " + _shorten(item.name.replace("\u202e", "<RLO>"), 120), "archive directory")
        if item.data is None:
            continue
        kind, detail = kinds.identify(item.data, item.name)
        if kind in kinds.PE_KINDS or kind in kinds.SCRIPT_KINDS | kinds.DOCUMENT_KINDS | kinds.ARCHIVE_KINDS | {"lnk", "elf"}:
            finding.children.append({"name": item.name, "kind": kind, "detail": detail, "data": item.data, "where": "archive member", "decoded": False})
    if listing.encrypted:
        locked = [item for item in listing.members if item.data is None]
        finding.notes.append("{0} member(s) are password protected".format(len(locked)))
        if len(locked) == len(listing.members):
            finding.unreadable = "every member is password protected"
            finding.next_step = "get the password (often in the message that delivered it) and extract on an analysis VM"
    active = [item for item in finding.children if item["kind"] in kinds.PE_KINDS or item["kind"] in kinds.SCRIPT_KINDS - {"html"} or item["kind"] == "lnk"]
    if "lure_name" in finding.names() and any(_LURE_EXTENSION.search(item["name"]) or "\u202e" in item["name"] or re.search(r"\s{20,}\.\w{2,4}$", item["name"]) for item in active):
        finding.add("active_lure", "payload", 15, "the member with the misleading name is executable content", "archive member")
        finding.behaviours.append(("lure_archive", "Dropper (program posing as a document)", 75, "a program or script is named to look like a document"))
    if depth < MAX_DEPTH:
        for child in finding.children[:MAX_CHILDREN]:
            if child["kind"] in kinds.PE_KINDS or child["kind"] == "elf" or time.monotonic() > deadline:
                continue
            finding.members.append(analyse(child["data"], child["name"], depth + 1, deadline))


def analyse(data: bytes, name: str = "", depth: int = 0, deadline: Optional[float] = None) -> Finding:
    """Signals and behaviours of one file, members included. Writes nothing."""
    deadline = deadline if deadline is not None else time.monotonic() + TIME_BUDGET
    kind, detail = kinds.identify(data, name)
    finding = Finding(kind, detail, name)
    try:
        if kind in kinds.SCRIPT_KINDS:
            _script(finding, data)
        elif kind == "lnk":
            _shortcut(finding, data)
        elif kind in ("ole", "ooxml", "rtf"):
            _office(finding, data)
        elif kind == "pdf":
            _pdf(finding, data)
        elif kind == "msi":
            _msi(finding, data)
        elif kind in kinds.ARCHIVE_KINDS:
            _archive(finding, data, depth, deadline)
        elif kind == "text":
            _script(finding, data)
        elif kind == "elf":
            finding.unreadable = "ELF code is not analysed by this route"
            finding.next_step = "open it in Ghidra (native ELF import) or use a Linux triage tool"
        elif kind == "data":
            finding.unreadable = "the content has no recognised format (it may be an encrypted payload of another file)"
            finding.next_step = "find the program that reads this file and recover the key or format from its code"
    except Exception as exc:  # a damaged file must not stop the route
        finding.notes.append("{0} parser: {1}: {2}".format(kind, type(exc).__name__, str(exc)[:160]))
        if not finding.signals:
            finding.unreadable = "the {0} is damaged or malformed ({1})".format(_KIND_LABEL.get(kind, kind), type(exc).__name__)
            finding.next_step = "check whether the file is complete; inspect it with a hex editor"
    return finding


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------


def _signature(data: bytes, kind: str) -> Tuple[str, str]:
    """Windows' verdict on the file's own signature (no revocation check: that would use the network)."""
    suffix = {"powershell": ".ps1", "vbscript": ".vbs", "javascript": ".js", "wsf": ".wsf", "msi": ".msi", "cab": ".cab"}.get(kind)
    if suffix is None or (kind not in ("msi", "cab") and b"SIG" not in data and b"S\0I\0G" not in data):
        return "", ""
    from ida_ai_malware_analyst_plugin.analysis.pe_static import signature_trust

    with tempfile.TemporaryDirectory(prefix="malnex_sig_") as folder:
        path = Path(folder) / ("file" + suffix)
        path.write_bytes(data)
        try:
            return signature_trust(str(path), check_revocation=False)
        except Exception:
            return "", ""


def _all(finding: Finding, prefix: str = "") -> List[Tuple[str, Finding]]:
    label = prefix + finding.name if prefix else ""
    output = [(label, finding)]
    for member in finding.members:
        output += _all(member, (label + " > ") if label else "member ")
    return output


def _indicators(findings: Sequence[Tuple[str, Finding]], raw: str) -> List[Dict[str, Any]]:
    """Network addresses that appear only after decoding."""
    output, seen = [], set()
    for label, finding in findings:
        for where, text in finding.texts:
            for match in _URL.finditer(text):
                value = match.group(0).rstrip(".,;'\")")
                if value not in seen and value not in raw and len(output) < 100:
                    seen.add(value)
                    output.append({"kind": "url", "value": value, "layer": (label + ": " if label else "") + where})
    return output


def verdict_for(finding: Finding, unpack: Any = None, rules: Any = None, signature: Tuple[str, str] = ("", ""), raw: str = "") -> Dict[str, Any]:
    everything = _all(finding)
    label = _KIND_LABEL.get(finding.kind, finding.kind + (" archive" if finding.kind in kinds.ARCHIVE_KINDS else " file"))
    evidence, behaviours, notes = [], [], []
    score = 0
    for where, item in everything:
        own = sum(signal.weight for signal in item.signals)
        score = max(score, min(39, own))      # without a behaviour the signals alone never reach the suspicious band
        for signal in item.signals:
            evidence.append(signal.line() + (" in " + where if where else ""))
        behaviours += [(key, subtype, value, why, where) for key, subtype, value, why in item.behaviours]
        notes += ["{0}: {1}".format(where, note) if where else note for note in item.notes]
    findings = tuple(getattr(unpack, "findings", ()) or ())
    for item in findings:
        if item.weight > 0:
            evidence.append("[+{0}] [CONFIRMED] {1} ({2})".format(item.weight, item.description, item.location or "decoded layer"))
    # A program the peel decoded out of a script or document, plus code that runs or drops it
    if any(item.category == "unpacked_payload" and item.weight > 0 for item in findings) and not any(key == "dropper" for key, *_r in behaviours):
        if finding.kind in kinds.SCRIPT_KINDS | {"lnk", "ole", "ooxml", "rtf", "pdf"} and finding.groups() & {"execute", "drop", "memory"}:
            behaviours.append(("dropper", "Dropper (embedded program)", 80, "carries an encoded program and the code to write or run it", ""))
    hits = tuple(getattr(rules, "hits", ()) or ()) + tuple(getattr(unpack, "rule_hits", ()) or ())
    families = list(dict.fromkeys(hit.family for hit in hits if hit.family))
    strong_hit = next((hit for hit in hits if getattr(hit, "user", False)), None) or (hits[0] if hits else None)
    if strong_hit is not None:
        user = bool(getattr(strong_hit, "user", False))
        evidence.append("[+{0}] [CONFIRMED] family rule {1} matches ({2})".format(40 if user else 25, strong_hit.rule, strong_hit.source))
        behaviours.append(("family", "Known malware family — {0}".format(strong_hit.family.title()), 88 if user else 78, "a family rule matches", ""))
    mitigating = []
    trusted = signature[0] == "valid"
    if trusted:
        mitigating.append("[-30] [CONFIRMED] valid, trusted signature: {0}".format(signature[1]))
    classification, subtype, summary = "LEGITIMATE", label, ""
    # PUP behaviours never make MALWARE. With one present, persistence / update download are traits of the PUP
    # (noted as "malicious traits"); real malware behaviour (credential theft, injection, ...) still makes MALWARE.
    unwanted = [entry for entry in behaviours if entry[0].startswith("pup_")]
    hostile = [entry for entry in behaviours if not entry[0].startswith("pup_")]
    traits = [entry for entry in hostile if unwanted and entry[0] in _PUP_TRAITS]
    hostile = [entry for entry in hostile if entry not in traits]
    best = max(hostile, key=lambda entry: entry[2]) if hostile else None
    worst_pup = max(unwanted, key=lambda entry: entry[2]) if unwanted else None
    signal_count = sum(len(item.signals) for _w, item in everything)
    if best is not None and trusted and best[0] != "family":
        notes.append("behaviour seen but the file carries a valid trusted signature: {0} ({1})".format(best[1], best[3]))
        best = None
    remote_run = any(item.groups() >= {"download", "execute"} for _w, item in everything)
    unreadable = finding.unreadable
    if best is not None:
        classification, subtype = "MALWARE", best[1]
        score = min(98, best[2] + 3 * (len({entry[0] for entry in behaviours}) - 1))
        confidence = min(97, 62 + score // 5 + 3 * min(5, len({s.group for _w, i in everything for s in i.signals})))
        summary = "This {0} is malicious: {1}{2}.".format(label, best[3], " (in {0})".format(best[4]) if best[4] else "")
        if worst_pup is not None:
            notes.append("also potentially unwanted: {0} ({1})".format(worst_pup[1], worst_pup[3]))
    elif worst_pup is not None:
        classification = "PUP/PUA"
        subtype = worst_pup[1] + (" with malicious traits" if traits else "")
        score = max(45, min(69, worst_pup[2] + 4 * len({entry[0] for entry in unwanted + traits}) - 4))
        confidence = min(85, 62 + 3 * min(6, len({s.group for _w, i in everything for s in i.signals})))
        summary = "This {0} is potentially unwanted: {1}{2}{3}.".format(
            label, worst_pup[3], " (in {0})".format(worst_pup[4]) if worst_pup[4] else "",
            "; it also " + "; ".join(entry[3] for entry in traits) if traits else "")
    elif unreadable and not signal_count:
        classification, subtype, score, confidence = "SUSPICIOUS-INCONCLUSIVE", "Content not readable", 40, 30
        summary = "The content could not be read: {0}. Next step: {1}.".format(unreadable, finding.next_step)
    elif remote_run and not trusted:
        classification, subtype, score = "PUP/PUA", "PUP/Remote-Script-Runner", max(42, min(55, score + 10))
        confidence = 60
        summary = "This {0} downloads content and starts programs without hiding it. The outcome depends on what the server returns.".format(label)
    elif not trusted and any({"defender_off", "lsass_dump", "shadow_delete", "amsi_bypass"} & item.names() for _w, item in everything):
        classification, subtype, score, confidence = "PUP/PUA", "PUP/Riskware-SecurityTool", max(45, score), 60
        summary = "This {0} changes security or recovery settings, with no second malicious sign. It is an administration or hacking tool.".format(label)
    else:
        score = min(score, 25)
        confidence = max(60, 92 - score - (8 if any(item.notes for _w, item in everything) else 0))
        summary = "This {0} shows no malicious behaviour{1}.".format(label, " (its signals each have an ordinary explanation)" if signal_count else "")
        if trusted:
            score, confidence = max(0, score - 30), 95
    if unreadable and classification != "SUSPICIOUS-INCONCLUSIVE":
        notes.append("partly unreadable: {0}. Next step: {1}".format(unreadable, finding.next_step))
    programs = [child for _w, item in everything for child in item.children if child["kind"] in kinds.PE_KINDS or child["kind"] == "elf"]
    if programs and classification == "LEGITIMATE":
        notes.append("contains {0} program(s) that need their own verdict (see children): this verdict covers the container only".format(len(programs)))
        confidence = min(confidence, 60)
    band = next((key, text) for limit, key, text in _BANDS if score >= limit)
    headline = "VERDICT: {0} ({1}/100) | {2} / {3} - confidence {4}%".format(band[1], score, classification, subtype, confidence)
    hidden = [{"kind": k, "value": v, "layer": i} for k, v, i in (getattr(unpack, "indicators", ()) or ())]
    known = {item["value"] for item in hidden}
    hidden += [item for item in _indicators(everything, raw) if item["value"] not in known]
    return {
        "classification": classification, "subtype": subtype, "confidence": confidence, "headline": headline, "language": finding.kind,
        "author_functions": 0, "total_functions": 0, "family_hints": families, "confidence_factors": [
            "{0} signal(s)".format(signal_count), "{0} corroborated behaviour(s)".format(len(behaviours))] + (["trusted signature"] if trusted else []),
        "family_rules": [{"rule": hit.rule, "family": hit.family, "source": hit.source, "user": bool(getattr(hit, "user", False)), "functions": []} for hit in hits],
        "final_payloads": [], "hidden_indicators": hidden, "decided_by": "local", "ai_raised": False,
        "score": score, "band": band[0], "band_label": band[1], "local_band": band[0], "evidence": evidence, "mitigating": mitigating,
        "packing_indicators": [], "library_ratio": 0.0, "summary": summary, "model_band": None, "model_band_label": None, "model_rationale": None,
        "model_evidence": [], "model_disagreements": [], "notes": list(dict.fromkeys(notes))[:40],
        "behaviours": [{"key": key, "subtype": name, "score": value, "why": why, "where": where} for key, name, value, why, where in behaviours],
        "unreadable": unreadable, "next_step": finding.next_step if classification == "SUSPICIOUS-INCONCLUSIVE" else ""}


def combine(verdict: Dict[str, Any], child_verdicts: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Container verdict after its children were triaged: a malicious child raises it, nothing lowers it."""
    result = dict(verdict)
    order = {"LEGITIMATE": 0, "SUSPICIOUS-INCONCLUSIVE": 1, "PUP/PUA": 2, "MALWARE": 3}
    for child in child_verdicts:
        if order.get(child.get("classification", ""), 0) > order.get(result["classification"], 0):
            name = child.get("name", "a contained file")
            result.update({
                "classification": child["classification"], "subtype": "Contains: {0}".format(child.get("subtype", "")), "score": max(result["score"], child.get("score", 0)),
                "confidence": child.get("confidence", 60), "band": child.get("band", result["band"]), "band_label": child.get("band_label", result["band_label"]),
                "summary": "This file contains {0}, which is {1} ({2}).".format(name, child["classification"], child.get("subtype", "")),
                "evidence": list(result["evidence"]) + ["[+{0}] [CONFIRMED] contained file {1} is {2}".format(child.get("score", 0), name, child["classification"])]})
            result["local_band"] = result["band"]
            result["headline"] = "VERDICT: {0} ({1}/100) | {2} / {3} - confidence {4}%".format(
                result["band_label"], result["score"], result["classification"], result["subtype"], result["confidence"])
    return result


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _write_children(finding: Finding, case: Path) -> List[Dict[str, Any]]:
    """Child files as read-only data: ``members\\<nn>_<sha256[:12]>.bin`` (names from the sample are never paths)."""
    folder = case / "members"
    output, seen = [], set()
    for label, item in _all(finding):
        for child in item.children:
            digest = hashlib.sha256(child["data"]).hexdigest()
            if digest in seen or len(output) >= MAX_CHILDREN:
                continue
            seen.add(digest)
            folder.mkdir(parents=True, exist_ok=True)
            existing = next(iter(folder.glob("*_{0}.bin".format(digest[:12]))), None)
            path = existing or folder / "{0:02d}_{1}.bin".format(len(output), digest[:12])
            if existing is None:
                path.write_bytes(child["data"])
                path.chmod(stat.S_IREAD)
            output.append({"path": str(path), "name": child["name"], "kind": child["kind"], "detail": child["detail"], "sha256": digest,
                           "size": len(child["data"]), "where": (label + ": " if label else "") + child["where"], "decoded": child["decoded"]})
    return output


def _python_extra(finding: Finding, data: bytes, sample: Path, case: Path, name: str) -> None:
    """Compiled Python: decompile with pycdc (static parser). PyArmor: unpack with 1shot (static). Never imported or run."""
    import subprocess

    from engine import toolpaths
    from engine.config import read_raw
    from engine.lang import pyarmor

    texts: List[Tuple[str, str]] = []
    if finding.kind == "pyc":
        tools = toolpaths.resolve(read_raw()).get("tools", {})
        folder = case / "lang" / "pyc"
        folder.mkdir(parents=True, exist_ok=True)
        work = folder / (Path(name).stem + ".pyc")
        work.write_bytes(data)
        for tool, suffix in (("pycdc", ".py"), ("pycdas", ".das.txt")):
            exe = tools.get(tool)
            if not exe:
                continue
            done = subprocess.run([exe, str(work)], stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=90, cwd=str(folder), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if done.stdout.strip():
                (folder / (work.stem + suffix)).write_text(done.stdout, encoding="utf-8")
                texts.append(("{0} of {1}".format("decompiled" if tool == "pycdc" else "disassembly", work.name), done.stdout))
                finding.summary.setdefault("python", {})[tool] = "ok" + (" (incomplete)" if "Unsupported" in done.stderr
                                                                         or "incomplete" in done.stdout else "")
                if tool == "pycdc" and "Unsupported" not in done.stderr and "incomplete" not in done.stdout:
                    break
                if tool == "pycdas":     # pycdc could not finish: statements rebuilt from the disassembly
                    from engine.lang import pydas

                    rebuilt = pydas.reconstruct(done.stdout)
                    if rebuilt:
                        (folder / (work.stem + ".rebuilt.py")).write_text(rebuilt, encoding="utf-8")
                        texts.append(("rebuilt from the disassembly of " + work.name, rebuilt))
                        finding.summary.setdefault("python", {})["rebuilt"] = rebuilt.count("\n")
        if not texts:
            finding.unreadable = "compiled Python that pycdc could not decompile (or pycdc is not set up)"
            finding.next_step = "decompile the .pyc with a decompiler that matches its Python version (pycdc, decompyle3)"
    if pyarmor.armored(data) or any(pyarmor.armored(text.encode("utf-8", "replace")) for _w, text in texts):
        source = sample
        if texts and finding.kind == "pyc":
            source = case / "lang" / "pyc" / (Path(name).stem + ".py")
        result = pyarmor.unpack_script(source, case)
        finding.summary["pyarmor"] = {key: result.get(key) for key in ("status", "note")}
        finding.summary["pyarmor"].update({"sources": len(result["sources"]), "disassembly": len(result["disassembly"])})
        for path in result["sources"] + (result["disassembly"] if not result["sources"] else []):
            texts.append(("PyArmor decrypted " + Path(path).name, Path(path).read_text(encoding="utf-8", errors="replace")))
        if result["status"] != "ok":
            finding.notes.append("PyArmor: {0}; the pyarmor_runtime file that came with the script may be needed".format(result["status"]))
            finding.next_step = finding.next_step or ("supply the pyarmor_runtime folder that came with the script and re-run, "
                                                      "or unpack it with Pyarmor-Static-Unpack-1shot -r <runtime>")
    if texts:
        for where, text in texts:
            analyse_script(finding, text[:scripts.MAX_TEXT], "python", where)
        finding.behaviours = []
        script_behaviours(finding)


def run(config: Dict[str, Any], sample: Path, case: Path, unpack: Any = None, rules: Any = None, name: str = "") -> Dict[str, Any]:
    """Analyse a non-PE sample. ``name``: its original file name. Writes ``members\\`` and ``nonpe\\`` in the case."""
    del config   # reserved: limits are module constants
    started = time.monotonic()
    sample = Path(sample)
    size = sample.stat().st_size
    with open(sample, "rb") as handle:
        data = handle.read(MAX_FILE)
    finding = analyse(data, name or sample.name)
    try:
        _python_extra(finding, data, sample, case, name or sample.name)
    except Exception as exc:  # optional tools; never stop the route
        finding.notes.append("Python step: {0}: {1}".format(type(exc).__name__, str(exc)[:160]))
    if size > MAX_FILE:
        finding.notes.append("only the first {0} MiB were read".format(MAX_FILE >> 20))
    signature = _signature(data, finding.kind)
    raw = data[:32 << 20].decode("latin-1") + (kinds.decode_text(data[:8 << 20]) if kinds.looks_text(data) else "")
    verdict = verdict_for(finding, unpack, rules, signature, raw)
    children = _write_children(finding, case)
    folder = case / "nonpe"
    folder.mkdir(parents=True, exist_ok=True)
    decoded = "\n\n".join("===== {0} =====\n{1}".format((label + ": " if label else "") + where, text) for label, item in _all(finding) for where, text in item.texts)
    if decoded:
        (folder / "deobfuscated.txt").write_text(decoded[:32 << 20], encoding="utf-8", errors="replace")
    summary = {"kind": finding.kind, "detail": finding.detail, "original_name": name or sample.name, "signature": {"status": signature[0], "detail": signature[1]},
               "facts": finding.summary, "members": [{"name": label, "kind": item.kind, "signals": [s.name for s in item.signals], "facts": item.summary}
                                                     for label, item in _all(finding)[1:]],
               "signals": [signal.__dict__ for signal in finding.signals], "children": children, "seconds": round(time.monotonic() - started, 2)}
    (folder / "nonpe.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    return {"route": "non-pe", "kind": finding.kind, "verdict": verdict, "text": render(verdict, finding, children), "children": children, "summary": summary}


def render(verdict: Dict[str, Any], finding: Finding, children: Sequence[Dict[str, Any]]) -> str:
    lines = [verdict["headline"], "", "File: {0} ({1})".format(_KIND_LABEL.get(finding.kind, finding.kind), finding.detail), "", "Justification:", "  " + verdict["summary"], "", "Why:"]
    lines += ["  " + item for item in verdict["evidence"][:40]] or ["  (no signal)"]
    if verdict["behaviours"]:
        lines += ["", "Behaviours (each from independent signals):"] + ["  {0}: {1}{2}".format(
            item["subtype"], item["why"], " [" + item["where"] + "]" if item["where"] else "") for item in verdict["behaviours"]]
    lines += ["", "Mitigating:"] + (["  " + item for item in verdict["mitigating"]] or ["  (none)"])
    for title, items in (("File facts:", finding.lines[:60]),
                         ("Addresses visible only after decoding:", ["{0} ({1})".format(i["value"], i["layer"]) for i in verdict["hidden_indicators"][:40]]),
                         ("Contained files (members\\, read-only):", ["{0}: {1}, {2:,} bytes, sha256 {3} ({4})".format(
                             _shorten(i["name"], 100), i["kind"], i["size"], i["sha256"], i["where"]) for i in children[:60]]),
                         ("Notes:", verdict["notes"])):
        if items:
            lines += ["", title] + ["  " + item for item in items]
    return "\n".join(lines) + "\n"
