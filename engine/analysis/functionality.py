"""What a program does, from its own code: the APIs its author functions call, grouped by function, with the
function addresses as evidence, plus its identity (version information, signer, exports). Static facts only.

Used as the justification of a CLEAN verdict ("it reads the computer name and prints it: GetComputerNameExW in
sub_140001200") and shown for every verdict as "What it does".
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Sequence, Tuple

#: (what it does, API name pattern); first match wins for each API
GROUPS: Tuple[Tuple[str, str], ...] = (
    ("reads its command line", r"^(__w?getmainargs|GetCommandLine[AW]|CommandLineToArgvW|_?_p___w?argv)$"),
    ("prints to the console", r"^(WriteConsole[AW]?|GetStdHandle|w?printf|fw?printf|puts|_?putws|_?cw?printf|_?vfw?printf|fputws?|SetConsole\w+)$"),
    ("reads console input", r"^(ReadConsole[AW]?|_?getw?ch|fgetws?|gets)$"),
    ("reads system information", r"^(GetComputerName(Ex)?[AW]|GetUserName(Ex)?[AW]|GetVersion(Ex)?[AW]?|RtlGetVersion|GetSystemInfo|"
                                 r"GetNativeSystemInfo|GetSystemMetrics|GetNetworkParams|GetAdaptersInfo|GetAdaptersAddresses|"
                                 r"GlobalMemoryStatus(Ex)?|GetLogicalDrives|GetDiskFreeSpace(Ex)?[AW]|GetSystemDirectory[AW]|"
                                 r"GetWindowsDirectory[AW]|GetTimeZoneInformation)$"),
    ("changes system settings", r"^(SetComputerName(Ex)?[AW]|SetSystemTime|SetLocalTime|SystemParametersInfo[AW]|ChangeDisplaySettings(Ex)?[AW])$"),
    ("shows windows and dialogs", r"^(CreateWindowEx[AW]|DialogBox(Param|IndirectParam)?[AW]|CreateDialog(Param|IndirectParam)?[AW]|"
                                  r"MessageBox(Ex|Indirect)?[AW]|ShowWindow|RegisterClass(Ex)?[AW]|GetMessage[AW]|DispatchMessage[AW]|"
                                  r"TaskDialog(Indirect)?|PropertySheet[AW]?)$"),
    ("draws graphics", r"^(BeginPaint|EndPaint|BitBlt|StretchBlt|TextOut[AW]|DrawText(Ex)?[AW]|CreateCompatibleDC|Gdip\w+|"
                       r"D3D\w+|Direct3DCreate\w*|D2D1\w+)$"),
    ("opens common file dialogs", r"^(GetOpenFileName[AW]|GetSaveFileName[AW]|SHBrowseForFolder[AW]?|ChooseColor[AW]|ChooseFont[AW])$"),
    ("reads and writes files", r"^(CreateFile[AW2]?|ReadFile(Ex)?|WriteFile(Ex)?|_?wfopen|fopen|fread|fwrite|GetFileSize(Ex)?|"
                               r"SetFilePointer(Ex)?|FlushFileBuffers|CreateFileMapping[AW]|MapViewOfFile)$"),
    ("lists, copies, moves or deletes files", r"^(FindFirstFile(Ex)?[AW]|FindNextFile[AW]|CopyFile(Ex)?[AW]|MoveFile(Ex|WithProgress)?[AW]|"
                                              r"DeleteFile[AW]|CreateDirectory(Ex)?[AW]|RemoveDirectory[AW]|SetFileAttributes[AW]|"
                                              r"SHFileOperation[AW])$"),
    ("reads or writes the registry", r"^(Reg(Open|Create|Query|Set|Delete|Enum|Close|Get|Flush|Load|Save|Notify|Connect|Copy|"
                                     r"Rename|Restore|Replace|Unload)\w*|SHGetValue[AW]|SHSetValue[AW]|SHRegGetValue[AW])$"),
    ("uses the network", r"^(socket|WSASocket[AW]|connect|WSAConnect|send|recv|sendto|recvfrom|bind|listen|accept|WSAStartup|"
                         r"gethostbyname|getaddrinfo|GetAddrInfo[WExA]*|WinHttp\w+|Internet\w+|HttpOpenRequest[AW]|HttpSendRequest\w*|"
                         r"URLDownloadTo\w+|DnsQuery\w*|IcmpSendEcho\w*|WNet\w+|NetShare\w+|NetServer\w+)$"),
    ("starts programs or opens documents", r"^(CreateProcess(AsUser|WithLogon|WithToken)?[AW]|ShellExecute(Ex)?[AW]|WinExec|system|_wsystem)$"),
    ("works with other processes", r"^(OpenProcess|TerminateProcess|EnumProcesses|CreateToolhelp32Snapshot|Process32(First|Next)W?|"
                                   r"Module32(First|Next)W?|ReadProcessMemory|WriteProcessMemory|VirtualAllocEx|CreateRemoteThread(Ex)?)$"),
    ("manages Windows services", r"^(OpenSCManager[AW]|CreateService[AW]|OpenService[AW]|StartService(CtrlDispatcher)?[AW]|"
                                 r"ControlService|ChangeServiceConfig2?[AW]|DeleteService|RegisterServiceCtrlHandler(Ex)?[AW])$"),
    ("schedules or waits on timers", r"^(SetTimer|CreateWaitableTimer(Ex)?[AW]|SetWaitableTimer|timeSetEvent|CreateTimerQueueTimer)$"),
    ("uses cryptography", r"^(Crypt\w+|BCrypt\w+|NCrypt\w+|CertOpen\w+|CertFind\w+)$"),
    ("uses the clipboard", r"^(OpenClipboard|GetClipboardData|SetClipboardData|EmptyClipboard)$"),
    ("plays or records sound", r"^(PlaySound[AW]?|waveOut\w+|waveIn\w+|mciSendString[AW]|sndPlaySound[AW])$"),
    ("prints documents", r"^(StartDoc[AW]|StartPage|EndDoc|OpenPrinter[AW]|PrintDlg(Ex)?[AW])$"),
    ("loads libraries at run time", r"^(LoadLibrary(Ex)?[AW]|GetProcAddress|LdrLoadDll)$"),
    ("uses COM / OLE components", r"^(CoCreateInstance(Ex)?|CoInitialize(Ex)?|OleInitialize|CLSIDFromProgID)$"),
)
_COMPILED = tuple((label, re.compile(pattern)) for label, pattern in GROUPS)
_IDENTITY = ("FileDescription", "ProductName", "CompanyName", "OriginalFilename")
MAX_APIS = 4


def _plain(value: Any) -> str:
    """Version text without the (often mis-decoded) trademark signs."""
    return re.sub(r"\s+", " ", re.sub("\u00c2?[\u00ae\u00a9]|[\ufffd\u2122]|\u00e2\u201e\u00a2", "", str(value))).strip()


def _group(api: str) -> str:
    name = api.split("!")[-1]
    for label, pattern in _COMPILED:
        if pattern.match(name) or pattern.match(name.lstrip("_")):
            return label
    return ""


def _author(overview: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [item for item in overview.get("functions") or () if isinstance(item, dict)
            and not item.get("library") and not item.get("thunk") and str(item.get("origin") or "") not in ("library", "compiler")]


def describe(overview: Dict[str, Any], pe: Any = None) -> List[str]:
    """Lines that say what the program does, each with its evidence (APIs and the functions that call them)."""
    lines: List[str] = []
    get = (lambda key: pe.get(key)) if isinstance(pe, dict) else (lambda key: getattr(pe, key, None))
    version = dict((str(key), _plain(value)) for key, value in (get("version_info") or ()) if key in _IDENTITY) if pe is not None else {}
    identity = [version[key] for key in ("FileDescription", "ProductName") if version.get(key)]
    if identity:
        lines.append("identifies itself as {0}{1}{2}".format(
            " / ".join(dict.fromkeys(identity)), " by " + version["CompanyName"] if version.get("CompanyName") else "",
            ", signed by " + str(get("signer")) if pe is not None and get("signature_verified") and get("signer") else ""))
    exports = list(get("exports") or ()) if pe is not None else []
    if pe is not None and get("is_dll"):
        lines.append("a DLL that exports {0} function(s){1}".format(len(exports), ": " + ", ".join(
            str(item.get("name") if isinstance(item, dict) else item) for item in exports[:5]) if exports else ""))
    found: Dict[str, Dict[str, List[str]]] = {}
    for function in _author(overview):
        where = str(function.get("name") or hex(int(function.get("address") or 0)))
        for api in function.get("imports_called") or ():
            label = _group(str(api))
            if label:
                found.setdefault(label, {}).setdefault(str(api).split("!")[-1], []).append(where)
    order = [label for label, _pattern in GROUPS]
    for label in sorted(found, key=order.index):
        apis = found[label]
        shown = ", ".join("{0} ({1}{2})".format(api, ", ".join(list(dict.fromkeys(where))[:3]),
                                               ", ..." if len(set(where)) > 3 else "") for api, where in list(apis.items())[:MAX_APIS])
        lines.append("{0}: {1}{2}".format(label, shown, " and {0} more".format(len(apis) - MAX_APIS) if len(apis) > MAX_APIS else ""))
    if not found and _author(overview):
        lines.append("its own code calls no Windows API of note (computation, string handling and C runtime only)")
    return lines


#: C / C++ runtime, font and framework text: not the program's own messages
_RUNTIME = re.compile(r"(?i)sans serif|ms shell dlg|courier new|bad (allocation|array|cast|exception)|string too long|"
                      r"invalid (argument|string position)|vector too long|unknown exception|runtime error|failfast|"
                      r"stack (around|corrupt)|pure virtual|deque iterator|map/set|program:|copyright|all rights reserved")


def text_examples(overview: Dict[str, Any], limit: int = 3) -> List[str]:
    """A few readable strings the author code uses (messages, usage text): what the user of the program sees."""
    seen: List[str] = []
    for function in _author(overview):
        for value in function.get("strings") or ():
            text = str(value.get("value") if isinstance(value, dict) else value).strip()
            words = text.split()
            if (8 <= len(text) <= 90 and len(words) >= 3 and sum(ch.isalpha() or ch in " .,'!?:" for ch in text) >= 0.85 * len(text)
                    and "%" not in text and any(word.islower() for word in words) and not _RUNTIME.search(text) and text not in seen):
                seen.append(text)
            if len(seen) >= limit:
                return seen
    return seen


def _groups(overview: Dict[str, Any]) -> Dict[str, List[str]]:
    """{what it does: [APIs]} for the author code, in GROUPS order."""
    found: Dict[str, List[str]] = {}
    for function in _author(overview):
        for api in function.get("imports_called") or ():
            label = _group(str(api))
            name = str(api).split("!")[-1]
            if label and name not in found.setdefault(label, []):
                found[label].append(name)
    order = [label for label, _pattern in GROUPS]
    return {label: found[label] for label in sorted(found, key=order.index)}


def _and(items: Sequence[str]) -> str:
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def paragraph(overview: Dict[str, Any], pe: Any = None, texts: Sequence[str] = ()) -> str:
    """One paragraph on what the program is and does, for an analyst (the per-API detail is ``describe``)."""
    get = (lambda key: pe.get(key)) if isinstance(pe, dict) else (lambda key: getattr(pe, key, None))
    version = dict((str(key), _plain(value)) for key, value in (get("version_info") or ()) if key in _IDENTITY) if pe is not None else {}
    name = next((version[key] for key in ("FileDescription", "ProductName") if version.get(key)), "")
    company = version.get("CompanyName", "")
    groups = _groups(overview)
    if pe is not None and get("is_dll"):
        kind = "a DLL exporting {0} function(s)".format(len(list(get("exports") or ())))
    elif "shows windows and dialogs" in groups:
        kind = "a windowed program"
    elif "prints to the console" in groups or "reads its command line" in groups:
        kind = "a console program"
    else:
        kind = "a program"
    who = (name + (" by " + company if company else "")) if name else "This file"
    text = "{0} is {1}".format(who, kind)
    if pe is not None and get("signature_verified") and get("signer"):
        text += ", signed by " + str(get("signer"))
    activities = list(groups)
    if activities:
        text += ": it " + _and(activities)
    elif _author(overview):
        text += ": its own code calls no Windows API of note (computation, string handling and C runtime only)"
    text += "."
    if texts:
        text += " Its messages include {0}.".format(", ".join('"{0}"'.format(item) for item in list(texts)[:2]))
    key = [apis[0] for apis in groups.values()][:6]
    if key:
        text += " Key calls: {0}.".format(", ".join(key))
    return text
