"""Library identification on the Ghidra export (L2, after ``export_overview.py``, before the IDA shim and L3).

Ghidra's Function ID marks only part of the runtime as library, so most of a Go, Rust, MinGW or clang binary used to
count as author code. This step reads ``ghidra_raw.json`` and the sample's bytes (nothing runs) and sets, per function:

* ``library`` (true/false), ``lib_source`` (``ghidra:fid``, ``flirt:<sig file>``, ``go:pclntab``, ``rust:path``,
  ``mingw:runtime``, ``crt:startup``, ``name:<origin>``, ``propagated``) and, when one is recovered, ``name``
  (the Ghidra name stays in ``ghidra_name``; ``fid`` keeps Ghidra's own library flag);
* ``linked_apis`` on author functions: the imported / wrapped APIs they reach through library code (depth
  ``libid.link_depth``), each with the library function the author code calls (``via``). ``direct`` marks a jump
  stub (thunk) to an import, which is the same as calling the import.

Sources, in order: Ghidra FID, FLIRT signatures (python-flirt; capa's open-source sigs in runtime\\sigs and the optional
``tools.flirt_sig_dirs``), Go pclntab names (std / dependencies vs the main module from the build info), Rust panic
Location / source paths, recognised runtime names, MinGW / libgcc / libstdc++ / CRT runtime strings, the CRT startup
chain up to main / WinMain, junk in encrypted executable sections, then propagation (called only by library code, no
author evidence) together with the structural rules (library-class vtables by RTTI, MSVC/MinGW linker islands), which
mark only "quiet" functions (no API, no non-runtime string; see design.md). Entry points, exports,
TLS callbacks, main / WinMain / DllMain, startup callees that may be DllMain, functions with author evidence and
functions whose address author code takes are never propagated. With fewer than ``MIN_AUTHOR`` author functions left
the propagation is undone; a binary never ends up without author code unless signatures / names identified all of it.

Idempotent: the export keeps the Ghidra originals, and a run with the same inputs (``libid.key``) changes nothing,
so cached exports (re-triage without --rescan) are handled the same way as fresh ones.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import time
from collections import deque
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from engine import toolpaths
from engine.lang import go as go_lang
from engine.lang._bin import Image

VERSION = 1
MIN_AUTHOR = 5
FLIRT_SCAN = 0x2000           # bytes read at each function start for the FLIRT match
MAX_LINKED = 48               # linked APIs kept per author function
MAX_VISIT = 400               # library functions walked per author function
EXIT_APIS = frozenset({"exit", "_exit", "_cexit", "_c_exit", "ExitProcess", "quick_exit", "_amsg_exit"})
AUTO_NAME = re.compile(r"^(?:sub|FUN|thunk_FUN|LAB|j_sub|nullsub)_[0-9A-Fa-f]+$")
SEH_NAME = re.compile(r"^(?:Unwind|Catch|Catch_All|Filter|__except_filter)@[0-9A-Fa-f]+$")

#: IDA sig files used per toolchain (from tools.flirt_sig_dirs); capa's sigs (runtime\sigs) are always used.
IDA_SIGS = {
    "msvc": ("vc32rtf", "vc32_14", "vc32ucrt", "vcseh", "vcextra", "vc7atl", "vc8atl", "vc32mfc",
             "vc64rtf", "vc64_14", "vc64ucrt", "vc64seh", "vc64extra", "vc64atl", "vc64mfc", "mssdk32", "mssdk64"),
    "go": ("go_std_abi0", "go_std_abiinternal"),
    "delphi": ("bds", "bds2006", "bds2007", "bds40", "bds8rw32", "bds8vcl", "bds8ext", "bdsext", "bdsboost", "b32vcl"),
    "mingw": ("gcc32rtf",),
}
IDA_SIGS["unknown"] = IDA_SIGS["msvc"]
IDA_SIGS["rust"] = IDA_SIGS["msvc"]

# Runtime strings only the MinGW-w64 CRT, libgcc, libstdc++ and the MSVC CRT use. A function counts as library when
# every string it references is one of these (author code that inlines a std::string check also has its own strings).
RUNTIME_STRINGS = re.compile(
    r"Mingw-w64 runtime failure|pseudo relocation|VirtualQuery failed for %d bytes|VirtualProtect failed with code"
    r"|Address %p has no image-section|_matherr\(\)|Argument domain error \(DOMAIN\)|Argument singularity \(SIGN\)"
    r"|Overflow range error \(OVERFLOW\)|too small to be represented \(UNDERFLOW\)|Total loss of significance"
    r"|Partial loss of significance|_pei386_runtime_relocator|__register_frame_info|__deregister_frame_info"
    r"|libgcc_s_|libgcj|terminate called (?:after throwing|recursively|without an active exception)"
    r"|pure virtual method called|basic_string::|basic_string: construction from null|vector::_M_|__gnu_cxx::"
    r"|__gxx_personality|__cxa_|std::bad_alloc|std::bad_cast|std::bad_typeid|std::bad_array_new_length"
    r"|deleted virtual method called|GCC: \(|__mingw_|mingw_|Microsoft Visual C\+\+ Runtime Library"
    r"|Run-Time Check Failure|R6016|R6025|R6031|This application has requested the Runtime to terminate"
    r"|_CrtDbgReport|Debug Assertion Failed|HEAP CORRUPTION DETECTED"
)
GO_WRAPPER_PACKAGES = ("syscall", "golang.org/x/sys/windows", "internal/syscall/windows",
                       "internal/syscall/windows/registry", "golang.org/x/sys/windows/registry")
GO_NOT_API = frozenset({
    "NewLazyDLL", "NewLazySystemDLL", "LoadDLL", "MustLoadDLL", "LoadLibraryEx", "UTF16PtrFromString", "UTF16FromString",
    "StringToUTF16Ptr", "StringToUTF16", "BytePtrFromString", "ByteSliceFromString", "UTF16ToString", "NewCallback",
    "NewCallbackCDecl", "SyscallN", "Syscall", "Syscall6", "Syscall9", "Syscall12", "Syscall15", "Syscall18",
    "GetLastError", "FormatMessage", "EscapeArg", "ComposeCommandLine", "DecomposeCommandLine", "NewNTUnicodeString",
    "NewNTString", "ByteSliceToString", "StringToSid", "StringToUTF16Ptr", "UTF16PtrToString",
})
EXIT_NAMES = frozenset({"exit", "_exit", "_cexit", "ExitProcess"})
#: APIs the C runtime itself calls behind every program (exception dispatch, FLS, locks, abort / fast-fail, lazy
#: API lookups): reached through library code they are not linked to the author's function
CRT_PLUMBING = frozenset({
    "IsProcessorFeaturePresent", "IsDebuggerPresent", "RtlCaptureContext", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
    "RtlUnwindEx", "RtlUnwind", "RtlPcToFileHeader", "UnhandledExceptionFilter", "SetUnhandledExceptionFilter",
    "TerminateProcess", "GetCurrentProcess", "GetCurrentThreadId", "GetCurrentProcessId", "EncodePointer",
    "DecodePointer", "RaiseException", "FlsAlloc", "FlsFree", "FlsGetValue", "FlsSetValue", "TlsAlloc", "TlsFree",
    "TlsGetValue", "TlsSetValue", "InitializeSListHead", "InterlockedFlushSList", "InterlockedPushEntrySList",
    "InitializeCriticalSectionEx", "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSection",
    "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection", "TryEnterCriticalSection",
    "GetLastError", "SetLastError", "LoadLibraryExW", "LoadLibraryExA", "GetProcAddress", "FreeLibrary",
    "GetModuleHandleW", "GetModuleHandleExW", "GetModuleHandleA", "GetModuleFileNameW", "GetModuleFileNameA",
    "QueryPerformanceCounter", "GetSystemTimeAsFileTime", "GetStartupInfoW", "GetStdHandle", "GetFileType",
    "GetCommandLineA", "GetCommandLineW", "GetEnvironmentStringsW", "FreeEnvironmentStringsW", "GetProcessHeap",
    "HeapSize", "HeapReAlloc", "HeapValidate", "AreFileApisANSI", "GetACP", "GetOEMCP", "GetCPInfo", "IsValidCodePage",
    "LCMapStringW", "LCMapStringEx", "GetStringTypeW", "GetLocaleInfoW", "GetLocaleInfoEx", "CompareStringW",
    "CompareStringEx", "MultiByteToWideChar", "WideCharToMultiByte", "ExitProcess", "GetModuleHandleExA",
    "SetConsoleCtrlHandler", "OutputDebugStringA", "OutputDebugStringW", "Sleep",
})


# -- signatures -----------------------------------------------------------------------------------------------------

_MATCHERS: Dict[str, Tuple[Any, str]] = {}


def _sig_header(path: Path) -> Tuple[int, str]:
    """(app_types, library name) from an IDA .sig header; (0, "") when it is not one."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(300)
    except OSError:
        return 0, ""
    if head[:6] != b"IDASGN" or len(head) < 40:
        return 0, ""
    version, arch = head[6], head[7]
    if arch != 0:                                  # 0 = Intel x86 / x64 (IDA "pc")
        return 0, ""
    app = struct.unpack_from("<H", head, 14)[0]
    length = head[34]
    start = 37 + (4 if version >= 6 else 0) + (2 if version >= 8 else 0) + (2 if version >= 10 else 0)
    return app, head[start:start + length].decode("latin-1", "replace")


ATL_MFC = re.compile(r"(?i)atlmfc|mfc|atl$")
ATL_MFC_MARKERS = (b".?AVCWnd@@", b".?AVCObject@@", b"AfxWnd", b"AfxFrameOrView", b".?AVCCmdTarget@@", b"ATL:", b".?AVCAtl",
                   b"CAtlStringMgr", b"mfc1", b"MFC1")


def sig_files(dirs: Sequence[str], bits: int, toolchain: str, atl_mfc: bool = False) -> List[Path]:
    """The .sig files for this binary: capa's (runtime\\sigs) all, the IDA folder's by toolchain; bitness-checked.
    ATL / MFC sets (large, slow to load, and their short patterns name small CRT helpers wrongly) only when the
    binary carries ATL / MFC class names."""
    files: List[Path] = []
    runtime = Path(toolpaths.RUNTIME / "sigs").resolve()
    wanted = set(IDA_SIGS.get(toolchain, IDA_SIGS["unknown"]))
    flag = 0x200 if bits == 64 else 0x100
    for folder in dirs:
        base = Path(folder)
        own = base.resolve() == runtime or any(item.name.startswith(("1_flare", "2_flare", "3_flare")) for item in base.glob("*.sig"))
        for item in sorted(base.glob("*.sig")):
            if not own and item.stem.lower() not in wanted:
                continue
            if not atl_mfc and ATL_MFC.search(item.stem.split("_32_64")[0]):
                continue
            app, _name = _sig_header(item)
            if app and app & flag:
                files.append(item)
    return files


def _matchers(files: Sequence[Path]) -> Tuple[List[Tuple[str, Any]], List[str]]:
    """One compiled matcher per .sig file (cached per process: a batch loads each file once), and the failures."""
    import flirt

    out: List[Tuple[str, Any]] = []
    failed: List[str] = []
    for item in files:
        key = str(item)
        if key not in _MATCHERS:
            try:
                _MATCHERS[key] = (flirt.compile(flirt.parse_sig(item.read_bytes())), "")
            except Exception as exc:     # unsupported compression in some old IDA sigs
                _MATCHERS[key] = (None, "{0}: {1}".format(item.name, str(exc)[:80]))
        matcher, error = _MATCHERS[key]
        if matcher is not None:
            out.append((item.stem, matcher))
        else:
            failed.append(error)
    return out, failed


# -- helpers --------------------------------------------------------------------------------------------------------

def _api_name(text: str) -> str:
    """``KERNEL32.DLL::CreateFileW`` / ``PTR_CreateFileW_1800250d0`` / ``__imp_CreateFileW`` -> ``CreateFileW``."""
    text = str(text or "").split("::")[-1]
    match = re.match(r"^(?:PTR_|__imp_|_imp_|j_)?([A-Za-z_?@$][\w?@$]*?)(?:_[0-9a-fA-F]{6,16})?$", text)
    return match.group(1) if match else text


def _imports(sample: Path) -> Dict[int, str]:
    """IAT slot VA -> API name (``dll!ordinal`` for ordinals)."""
    try:
        import pefile

        pe = pefile.PE(str(sample), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception:
        return {}
    out: Dict[int, str] = {}
    for descriptor in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = (descriptor.dll or b"").decode("ascii", "replace").rsplit(".", 1)[0]
        for imp in descriptor.imports:
            out[int(imp.address)] = imp.name.decode("ascii", "replace") if imp.name else "{0}_{1}".format(dll, imp.ordinal)
    return out


def _tls_callbacks(image: Image, data: bytes) -> List[int]:
    if image.kind != "pe":
        return []
    rva, size = image.data_dir(9)
    off = image.rva_to_off(rva) if rva and size else -1
    if off < 0:
        return []
    width = 8 if image.is64 else 4
    fmt = "<Q" if image.is64 else "<I"
    try:
        pointer = struct.unpack_from(fmt, data, off + 3 * width)[0]
    except struct.error:
        return []
    out: List[int] = []
    at = image.va_to_off(pointer) if pointer else -1
    while at >= 0 and len(out) < 32:
        try:
            value = struct.unpack_from(fmt, data, at)[0]
        except struct.error:
            break
        if not value:
            break
        out.append(value)
        at += width
    return out


def _go_wrapper_api(name: str) -> str:
    """``golang.org/x/sys/windows.VirtualAlloc`` -> ``VirtualAlloc`` (Go's Windows API wrappers); else ""."""
    package = go_lang.package_of(name)
    if package not in GO_WRAPPER_PACKAGES:
        return ""
    base = name[len(package) + 1:]
    if not re.match(r"^[A-Z][A-Za-z0-9]+$", base) or base in GO_NOT_API or sum(1 for c in base if c.isupper()) < 2:
        return ""
    return base


class _Program:
    """Call graph, API references and string references of the export (instruction references only)."""

    def __init__(self, raw: Dict[str, Any], imports: Dict[int, str]) -> None:
        self.functions: Dict[int, Dict[str, Any]] = {int(f["entry"]): f for f in raw["functions"]}
        owner: Dict[int, int] = {}
        for entry, f in self.functions.items():
            for head in f.get("heads") or ():
                owner.setdefault(int(head), entry)
        self.owner = owner
        self.strings: Dict[int, str] = {int(s["address"]): str(s.get("value") or "") for s in raw.get("strings") or ()}
        self.calls: Dict[int, Set[int]] = {}
        self.callers: Dict[int, Set[int]] = {}
        self.takers: Dict[int, Set[int]] = {}
        self.apis: Dict[int, Set[str]] = {}
        self.data_refs: Dict[int, Set[int]] = {}
        self.call_sites: Dict[int, List[Tuple[int, int]]] = {}      # function -> [(head, target)] for calls / IAT refs
        for source, target, kind in raw.get("references") or ():
            entry = owner.get(int(source))
            if entry is None:
                continue
            target = int(target)
            if target in imports:
                self.apis.setdefault(entry, set()).add(_api_name(imports[target]))
                self.call_sites.setdefault(entry, []).append((int(source), target))
                continue
            if target in self.functions and target != entry:
                if kind in ("c", "j"):
                    self.calls.setdefault(entry, set()).add(target)
                    self.callers.setdefault(target, set()).add(entry)
                    self.call_sites.setdefault(entry, []).append((int(source), target))
                else:
                    self.takers.setdefault(target, set()).add(entry)
                continue
            if kind == "d":
                self.data_refs.setdefault(entry, set()).add(target)
        self.imports = imports
        for entry, f in self.functions.items():
            # a thunk to an external function that Ghidra resolved without an IAT reference
            if f.get("thunk") and not self.apis.get(entry) and not self.calls.get(entry) and "::" in str(f.get("name") or ""):
                self.apis.setdefault(entry, set()).add(_api_name(str(f["name"])))

    def referenced_strings(self, entry: int) -> List[str]:
        return [self.strings[t] for t in self.data_refs.get(entry, ()) if t in self.strings]


#: MFC / ATL / MSVC STL classes (the public MFC hierarchy): a vtable whose RTTI names one of them is library code.
MFC_CLASS = re.compile(
    r"^(?:CObject|CCmdTarget|CWnd|CWinApp\w*|CWinThread|CDocument|CView|CScrollView|CFormView|CFrameWnd\w*|CMDI\w+"
    r"|CDialog\w*|CPropertyPage\w*|CPropertySheet\w*|CMFC\w+|CD2D\w+|C\w*RenderTarget|C\w*Exception|CArray|CList|CMap\w*"
    r"|CPtr\w+|CObArray|CObList|CByteArray|CDWordArray|CWordArray|CUIntArray|CStringArray|CStringList|CGdiObject|CPen"
    r"|CBrush|CFont|CBitmap|CPalette|CRgn|CDC|CClientDC|CPaintDC|CWindowDC|CMetaFileDC|CCmdUI|CTestCmdUI"
    r"|CCommandLineInfo|CGestureConfig|CArchive|CFile|CMemFile|CStdioFile|CSharedFile|CRecentFileList|CDocTemplate"
    r"|CSingleDocTemplate|CMultiDocTemplate|CDockablePane\w*|CPane\w*|CBasePane|CToolBar\w*|CStatusBar\w*|CControlBar"
    r"|CReBar\w*|CDialogBar|CSplitterWnd\w*|COle\w+|CHtml\w+|CTooltipManager|CKeyboardManager|CMenuTearOffManager"
    r"|CShellManager|CContextMenuManager|CUserToolsManager|CFrameImpl|CDockingManager|CDockState|CMiniFrameWnd"
    r"|CPaneFrameWnd|CMultiPaneFrameWnd|CAnimateCtrl|CButton|CComboBox\w*|CEdit\w*|CListBox|CListCtrl|CListView"
    r"|CTreeCtrl|CTreeView|CTabCtrl|CStatic|CScrollBar|CSliderCtrl|CSpinButtonCtrl|CProgressCtrl|CRichEdit\w*"
    r"|CHeaderCtrl|CImageList|CToolTipCtrl|CDragListBox|CCheckListBox|CDateTimeCtrl|CMonthCalCtrl|CIPAddressCtrl"
    r"|CLinkCtrl|CNetAddressCtrl|CPagerCtrl|CHotKeyCtrl|CCriticalSection|CMutex|CEvent|CSemaphore|CSyncObject"
    r"|CSingleLock|CMultiLock|CHandleMap|CNoTrackObject|CThreadSlotData|C\w*Wrapper|CInternetSession|CHttp\w+|CFtp\w+"
    r"|CInternet\w+|CAsyncSocket|CSocket\w*|CRecordset|CDatabase|CDao\w+|CDataExchange|CPropExchange|CTypeLibCache\w*"
    r"|CSimpleList|CTypedSimpleList|CTaskDialog|CDataRecoveryHandler|CRestartManager\w*|CJumpList|CAppCommand\w*"
    r"|CTaskbarList\w*|CAfx\w+|CSettingsStore\w*|CVisualManager\w*|CMemDC|CDrawingManager|CToolTipInfo|CImage)$")
LIBRARY_NAMESPACE = ("@ATL@@", "@std@@", "@Concurrency@@", "@Microsoft@@", "@details@Concurrency@@", "@stdext@@")
JUNK_ENTROPY = 7.2          # an executable section this random holds encrypted / compressed data, not code
MIN_TABLE = 2               # pointers in a row that make a table (vtable, dispatch table)
MAX_GAP = 4                 # unidentified functions between two library functions that count as one linker island


def _same_block(raw: Dict[str, Any], first: int, second: int) -> bool:
    for block in raw.get("blocks") or ():
        if int(block["start"]) <= first < int(block["end"]):
            return int(block["start"]) <= second < int(block["end"])
    return False


def _entropy(blob: bytes) -> float:
    if not blob:
        return 0.0
    counts = [0] * 256
    for byte in blob:
        counts[byte] += 1
    import math

    total = len(blob)
    return -sum(c / total * math.log2(c / total) for c in counts if c)


def _block_bytes(block: Dict[str, Any], data: bytes, image: Image) -> bytes:
    off = image.va_to_off(int(block["start"]))
    return data[off:off + int(block["end"]) - int(block["start"])] if off >= 0 else b""


def _pointer_tables(raw: Dict[str, Any], data: bytes, image: Image, functions: Dict[int, Any]) -> List[List[Tuple[int, int]]]:
    """Runs of aligned pointers to function entries in the non-executable sections: ``[(slot va, function)]`` each.

    The export keeps only references made by instructions, so a function reached through a vtable or a dispatch table
    looked unreferenced; this reads those tables from the file (nothing runs)."""
    import array

    width, code = (8, "Q") if image.is64 else (4, "I")
    tables: List[List[Tuple[int, int]]] = []
    for block in raw.get("blocks") or ():
        if block.get("execute") or not block.get("initialized") or block.get("name") in ("Headers", ".rsrc", ".reloc"):
            continue
        blob = _block_bytes(block, data, image)[:64 * 1024 * 1024]
        blob = blob[:len(blob) // width * width]
        values = array.array(code)
        values.frombytes(blob)
        start, run = int(block["start"]), []
        for index, value in enumerate(values):
            if value in functions:
                run.append((start + index * width, value))
                continue
            if run:
                tables.append(run)
                run = []
        if run:
            tables.append(run)
    return tables


def _rtti_name(vtable: int, data: bytes, image: Image) -> str:
    """MSVC: the mangled class name (``.?AVCWnd@@``) of the vtable at ``vtable`` (its slot -1 points to the
    CompleteObjectLocator), or ""."""
    width = 8 if image.is64 else 4

    def read(va: int, size: int) -> bytes:
        off = image.va_to_off(va)
        return data[off:off + size] if off >= 0 else b""

    raw_col = read(vtable - width, width)
    if len(raw_col) != width:
        return ""
    col = struct.unpack("<Q" if image.is64 else "<I", raw_col)[0]
    field = read(col + 12, 4)
    if len(field) != 4:
        return ""
    descriptor = struct.unpack("<I", field)[0] + (image.image_base if image.is64 else 0)
    name = read(descriptor + 2 * width, 256).split(b"\0")[0]
    return name.decode("latin-1") if name.startswith((b".?AV", b".?AU")) else ""


def _class_of(name: str) -> str:
    """``CWnd`` from ``.?AVCWnd@@``; templates keep their ``?$`` head (``?$CArray``)."""
    return name[4:].split("@")[0] if name else ""


def _named_classes(functions: Dict[int, Any], lib: Dict[int, str], names: Dict[int, str]) -> Set[str]:
    """Classes that own a library function by its mangled name (``?Free@CAtlStringMgr@ATL@@...``)."""
    found: Set[str] = set()
    for entry in lib:
        name = names.get(entry) or str(functions[entry].get("name") or "")
        if name.startswith("?") and not name.startswith("??_"):
            parts = name.lstrip("?").split("@")
            if len(parts) > 2 and re.fullmatch(r"\$?[A-Za-z_]\w*", parts[1] or ""):
                found.add(parts[1])
    return found


def _junk_functions(raw: Dict[str, Any], data: bytes, image: Image, program: "_Program",
                    protected: Set[int]) -> Dict[int, str]:
    """Functions Ghidra cut out of encrypted / compressed bytes: inside an executable section with entropy of at
    least ``JUNK_ENTROPY``, and reached by no function outside it (a packer stub that the program calls is kept)."""
    found: Dict[int, str] = {}
    for block in raw.get("blocks") or ():
        if not block.get("execute") or not block.get("initialized"):
            continue
        start, end = int(block["start"]), int(block["end"])
        if _entropy(_block_bytes(block, data, image)[:8 * 1024 * 1024]) < JUNK_ENTROPY:
            continue
        inside = {entry for entry in program.functions if start <= entry < end}
        reached = {entry for entry in inside if entry in protected}
        for entry in inside:
            if any(c not in inside for c in program.callers.get(entry, set()) | program.takers.get(entry, set())):
                reached.add(entry)
        queue = deque(reached)
        while queue:
            for callee in program.calls.get(queue.popleft(), ()):
                if callee in inside and callee not in reached:
                    reached.add(callee)
                    queue.append(callee)
        name = re.sub(r"[^\x21-\x7e]", "_", str(block.get("name") or "?"))
        for entry in inside - reached:
            found[entry] = "junk:" + name
    return found


def _source_path(data: bytes, image: Image, address: int, strings: Dict[int, str]) -> str:
    """A source path referenced at ``address``: a string, or a Rust/Nim {ptr, len} panic Location record."""
    text = strings.get(address, "")
    if text and any(mark in text for mark in (".rs", "/src/", "\\src\\", "rustc", "cargo")):
        return text
    off = image.va_to_off(address)
    width = 8 if image.is64 else 4
    if off < 0 or off + 2 * width > len(data):
        return ""
    fmt = "<QQ" if image.is64 else "<II"
    pointer, length = struct.unpack_from(fmt, data, off)
    if not 4 <= length <= 300:
        return ""
    at = image.va_to_off(pointer)
    if at < 0:
        return ""
    try:
        value = data[at:at + length].decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if not value.isprintable() or not (value.endswith(".rs") or ".rs" in value[-12:] or ".nim" in value):
        return ""
    return value


# -- the step -------------------------------------------------------------------------------------------------------

def _key(config: Dict[str, Any], dirs: Sequence[str]) -> str:
    settings = config.get("libid") or {}
    code = Path(__file__).stat()           # an engine update re-runs the step on cached exports
    text = json.dumps({"v": VERSION, "code": [code.st_size, int(code.st_mtime)], "dirs": list(dirs),
                       "settings": {k: settings.get(k) for k in ("enabled", "flirt", "propagate", "link_depth")}},
                      sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def run(raw_path: Path, sample: Path, config: Dict[str, Any]) -> Dict[str, Any]:
    """Annotate ``raw_path`` in place; returns the stats (also stored as ``raw["libid"]``)."""
    raw_path = Path(raw_path)
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    settings = config.get("libid") or {}
    dirs = toolpaths.flirt_sig_dirs(config) if settings.get("flirt", True) else []
    key = _key(config, dirs)
    done = raw.get("libid") or {}
    if done.get("key") == key and done.get("version") == VERSION:
        return dict(done, reused=True)
    _restore(raw)
    if settings.get("enabled", True) is False:
        raw.pop("libid", None)
        raw_path.write_text(json.dumps(raw, separators=(",", ":")), encoding="utf-8")
        return {"enabled": False}
    stats = identify(raw, Path(sample).read_bytes(), Path(sample), dirs, settings)
    stats.update({"key": key, "version": VERSION})
    raw["libid"] = stats
    raw_path.write_text(json.dumps(raw, separators=(",", ":")), encoding="utf-8")
    return stats


def _restore(raw: Dict[str, Any]) -> None:
    """Back to Ghidra's own names and FID flags (a re-run starts from the same state)."""
    for f in raw.get("functions") or ():
        if "ghidra_name" in f:
            f["name"] = f["ghidra_name"]
        if "fid" in f:
            f["library"] = bool(f["fid"])
        for key in ("lib_source", "linked_apis", "lib_package"):
            f.pop(key, None)
        f["ghidra_name"] = f["name"]
        f["fid"] = bool(f.get("library"))


def _toolchain(raw: Dict[str, Any], data: bytes, image: Image, go_names: bool) -> str:
    if go_names:
        return "go"
    head = data[:64 * 1024 * 1024]
    if b"/rustc/" in head or b"\\rustc\\" in head or b".cargo\\registry" in head or b".cargo/registry" in head \
            or b"index.crates.io-" in head:
        return "rust"
    if b"Embarcadero" in head or b"Borland" in head and b"TObject" in head:
        return "delphi"
    sections = {s["name"] for s in image.sections}
    if b"Mingw-w64 runtime failure" in head or b"Unknown pseudo relocation" in head or (".CRT" in sections and ".tls" in sections
                                                                                    and b"__getmainargs" in head):
        return "mingw"
    return "msvc" if image.kind == "pe" else "unknown"


def identify(raw: Dict[str, Any], data: bytes, sample: Path, dirs: Sequence[str],
             settings: Dict[str, Any]) -> Dict[str, Any]:
    from ida_ai_malware_analyst_plugin.analysis import code_origin as co

    started = time.monotonic()
    image = Image(data)
    imports = _imports(sample)
    program = _Program(raw, imports)
    functions = program.functions
    bits = 64 if int((raw.get("program") or {}).get("bitness", 32)) == 64 else 32
    go_entries = go_lang.function_entries(data, image) if b"\xff Go buildinf:" in data or image.section(".gopclntab") \
        or b"runtime.goexit" in data else []
    go_names = {entry: name for entry, name in go_entries if entry in functions}
    toolchain = _toolchain(raw, data, image, bool(go_names))
    lib: Dict[int, str] = {}                   # entry -> lib_source
    author: Dict[int, str] = {}                # entry -> author evidence
    names: Dict[int, str] = {}                 # recovered names
    sources: Dict[str, int] = {}
    notes: List[str] = []

    def mark(entry: int, source: str, name: str = "") -> None:
        if entry in lib or entry in author:
            return
        lib[entry] = source
        if name:
            names[entry] = name

    before = sum(1 for f in functions.values() if not f.get("library") and not f.get("thunk"))
    for entry, f in functions.items():
        if f.get("fid"):
            lib[entry] = "ghidra:fid"

    entry_set = {int(item["address"]) for item in raw.get("entry_points") or ()}

    # 1. FLIRT (not needed when the Go pclntab names nearly every function)
    flirt_files: List[str] = []
    flirt_by_file: Dict[str, int] = {}
    if dirs and len(go_names) < 0.9 * max(1, len(functions)):
        files = sig_files(dirs, bits, toolchain, any(marker in data for marker in ATL_MFC_MARKERS))
        flirt_files = [item.name for item in files]
        try:
            matchers, failed = _matchers(files)
        except ImportError:
            matchers, failed = [], ["python-flirt is not installed"]
        if failed:
            notes.append("FLIRT files not loaded: " + "; ".join(failed[:4]))
        for entry, f in (functions.items() if matchers else ()):
            if f.get("thunk") or int(f.get("end", entry)) - entry < 5:
                continue
            off = image.va_to_off(entry)
            if off < 0:
                continue
            buffer = data[off:off + FLIRT_SCAN]
            found: Set[str] = set()
            owner = ""
            for stem, matcher in matchers:       # every file: a name is used only when all matches agree
                try:
                    matches = matcher.match(buffer)
                except Exception:
                    matches = []
                if not matches:
                    continue
                owner = owner or stem
                found |= {name for match in matches for name, kind, offset in match.names
                          if offset == 0 and kind in ("public", "local") and name and name != "?"}
            if not owner:
                continue
            current = str(f.get("name") or "")
            if len(found) != 1 and (entry in entry_set or int(f.get("end", entry)) - entry < 32):
                continue                    # short / entry-point functions: only an unambiguous match counts
            recovered = next(iter(found)) if len(found) == 1 and (AUTO_NAME.match(current) or not current) else ""
            if entry in lib:                # FID said library already: FLIRT may still name it
                if recovered:
                    names.setdefault(entry, recovered)
                continue
            if current in co.AUTHOR_ROOT_NAMES or found & co.AUTHOR_ROOT_NAMES:
                continue
            mark(entry, "flirt:" + owner, recovered)
            flirt_by_file[owner] = flirt_by_file.get(owner, 0) + 1

    # 2. Go: pclntab names; std / dependency packages are library, the main module is author code
    if go_names:
        info = go_lang._buildinfo(data, image) or {}
        main_module = str((info.get("main_module") or {}).get("path") or info.get("path") or "")
        deps = [str(item.get("path") or "") for item in info.get("deps") or ()]
        main_owner = "/".join(main_module.split("/")[:2]) if main_module.count("/") >= 2 else ""
        for entry, name in go_names.items():
            f = functions[entry]
            current = str(f.get("name") or "")
            if current != name:                # the pclntab name is the program's own (Ghidra may use "::")
                names[entry] = name
            package = go_lang.package_of(name)
            if package == "main" or (main_module and (package == main_module or package.startswith(main_module + "/"))):
                author[entry] = "go:main"
                if lib.get(entry, "").startswith("flirt"):
                    del lib[entry]
                continue
            if main_owner and package.startswith(main_owner + "/") and not any(
                    package == dep or package.startswith(dep + "/") for dep in deps):
                author[entry] = "go:owner"
                continue
            if not package or go_lang._is_std(package) or any(package == dep or package.startswith(dep + "/") for dep in deps):
                mark(entry, "go:pclntab")
            elif re.search(r"\.(?:com|org|net|io|in|dev|me|cc|co|xyz|ru|cn|de|uk)/", package + "/") and info.get("deps"):
                mark(entry, "go:pclntab")          # a module path the build info does not list: vendored library
            else:
                author[entry] = "go:package"       # unknown non-std package without build info: kept for analysis

    # 3. names Ghidra recovered (or FLIRT gave) that name runtime / std / third-party code
    language = {"go": co.GO, "rust": co.RUST, "delphi": co.DELPHI}.get(toolchain, co.CPP)
    for entry, f in functions.items():
        if entry in lib or entry in author or f.get("thunk"):
            continue
        name = names.get(entry) or str(f.get("name") or "")
        if not name or AUTO_NAME.match(name) or name in ("start", "entry"):
            continue
        if SEH_NAME.match(name):
            mark(entry, "name:compiler")
            continue
        origin = co.classify_function(name, language)
        if origin.origin in co.NON_AUTHOR_ORIGINS and origin.origin != co.THUNK:
            mark(entry, "name:" + origin.origin)
        else:                                  # an export / symbol / RTTI name that is not a library's
            author.setdefault(entry, "name")

    # 4. Rust (and Nim) source paths: library sources vs the project's own src\*.rs
    if toolchain == "rust" or b".nim" in data[:64 * 1024 * 1024] and b"nimMain" in data[:64 * 1024 * 1024]:
        for entry, f in functions.items():
            if f.get("thunk") or entry in author:
                continue
            library_hits = author_hits = 0
            for target in program.data_refs.get(entry, ()):
                path = _source_path(data, image, target, program.strings)
                if not path:
                    continue
                if co._CARGO_CRATE_RE.search(path) or co._CARGO_GIT_RE.search(path) or co._RUSTC_LIB_RE.search(path) \
                        or co._NIM_LIB_PATH_RE.search(path):
                    library_hits += 1
                elif path.endswith(".rs") or ".nim" in path:
                    author_hits += 1
            if author_hits:
                author[entry] = "rust:path"
                if lib.get(entry, "").startswith(("flirt", "name")):
                    del lib[entry]
            elif library_hits:
                mark(entry, "rust:path")

    # 5. runtime strings (MinGW-w64 CRT, libgcc, libstdc++, MSVC CRT): every referenced string is one of them
    for entry, f in functions.items():
        if entry in lib or entry in author or f.get("thunk"):
            continue
        texts = [text for text in program.referenced_strings(entry) if len(text.strip()) >= 4]
        if texts and all(RUNTIME_STRINGS.search(text) for text in texts):
            mark(entry, "mingw:runtime" if toolchain == "mingw" else "crt:runtime")

    # protected: entry points, exports, TLS callbacks, main / WinMain / DllMain, author evidence
    entry_points = [int(item["address"]) for item in raw.get("entry_points") or ()]
    pe_entry = next((int(item["address"]) for item in raw.get("entry_points") or () if item.get("name") == "entry"), None)
    protected: Set[int] = set(author) | {e for e in entry_points if e in functions}
    protected |= {e for e in _tls_callbacks(image, data) if e in functions}
    for entry, f in functions.items():
        if (names.get(entry) or f.get("name")) in co.AUTHOR_ROOT_NAMES:
            protected.add(entry)

    # 6. CRT startup chain: entry -> ... -> the call of main / WinMain (followed by exit)
    main = None
    if pe_entry in functions:
        main, chain = _find_main(program, pe_entry, lib)
        crt_seen = any(e in lib for e in chain) or toolchain == "mingw"
        if main is not None:
            protected.add(main)
            author.setdefault(main, "startup:main")
            if AUTO_NAME.match(str(functions[main].get("name") or "")) and main not in names:
                names[main] = "main"
            if crt_seen:
                for item in chain:
                    if item not in author and item not in lib:
                        lib[item] = "crt:startup"
        # what the startup code calls and no source identified may be main / WinMain / DllMain: never propagated.
        # With main found, only callees that reach about as much of the program as main does are kept.
        floor = len(_reach(program, main, 6)) // 2 if main is not None else 0
        for item in _reach(program, pe_entry, 4, through=lambda e: e in lib or e == pe_entry):
            for callee in program.calls.get(item, ()):
                if callee not in lib and (main is None or len(_reach(program, callee, 6)) >= max(2, floor)):
                    protected.add(callee)

    # 7. junk: functions decoded out of an encrypted executable section (not code anyone calls)
    def quiet(entry: int) -> bool:
        """No behaviour of its own that the later stages could cite: no API reference, no string but runtime text.
        The structural rules (junk, vtable, island) only ever mark quiet functions."""
        if program.apis.get(entry):
            return False
        return all(RUNTIME_STRINGS.search(text) for text in program.referenced_strings(entry) if len(text.strip()) >= 4)

    for entry, source in _junk_functions(raw, data, image, program, protected).items():
        if entry not in lib and entry not in author and quiet(entry):
            lib[entry] = source

    # 8. propagation, repeated until nothing changes:
    #    a) called only by library code, no author evidence
    #    b) a slot of a library class's vtable (MSVC RTTI names the class: ATL / std, MFC, or a class whose methods
    #       FLIRT / FID named). Vtables of other classes are left alone: an author class's vtable holds its own
    #       overrides next to the inherited library methods.
    #    c) linker islands: referenced by nothing at all (no call, no address, no table) between two library
    #       functions; MSVC links each library object file as one block.
    propagated: List[int] = []
    if settings.get("propagate", True):
        tables = _pointer_tables(raw, data, image, functions) if image.kind == "pe" else []
        table_refs: Dict[int, int] = {}
        for table in tables:
            for _slot, target in table:
                table_refs[target] = table_refs.get(target, 0) + 1
        vtables = []
        for table in tables:
            if len(table) >= MIN_TABLE:
                name = _rtti_name(table[0][0], data, image)
                if name:
                    vtables.append((name, table))
        order = sorted(e for e, f in functions.items() if not f.get("thunk"))

        def spread(entry: int, source: str) -> bool:
            if entry in lib or entry in protected or functions[entry].get("thunk"):
                return False
            if source != "propagated" and not quiet(entry):
                return False
            lib[entry] = source
            propagated.append(entry)
            return True

        changed, rounds = True, 0
        while changed and rounds < 64:
            changed, rounds = False, rounds + 1
            for entry, f in functions.items():
                if entry in lib or entry in protected or f.get("thunk"):
                    continue
                incoming = (program.callers.get(entry, set()) | program.takers.get(entry, set())) - {entry}
                # junk "calls" are random bytes: they never make a real function library
                if not incoming or not all(c in lib and not lib[c].startswith("junk:") for c in incoming):
                    continue
                # a caller marked only by structure (vtable / island) carries no proof: then the callee must be quiet
                structural = any(lib[c].startswith(("propagated:", "propagated*")) for c in incoming)
                if structural and not quiet(entry):
                    continue
                changed |= spread(entry, "propagated*" if structural else "propagated")
            classes = _named_classes(functions, lib, names)
            for name, table in vtables:
                cls = _class_of(name)
                if not (cls in classes or MFC_CLASS.match(cls) or any(space in name for space in LIBRARY_NAMESPACE)):
                    continue
                for _slot, target in table:
                    changed |= spread(target, "propagated:vtable")
            # Rust / Go / Delphi codegen interleaves generic library code with the crate's own: islands only for MSVC / MinGW
            index = 1 if toolchain in ("msvc", "mingw") else len(order)
            while index < len(order) - 1:
                if order[index] in lib:
                    index += 1
                    continue
                end = index
                while end < len(order) and order[end] not in lib and end - index < MAX_GAP:
                    end += 1
                gap = order[index:end]
                before_lib = lib.get(order[index - 1], "")
                after_lib = lib.get(order[end], "") if end < len(order) else ""
                members = set(gap)

                def inner(entry: int) -> bool:
                    incoming = (program.callers.get(entry, set()) | program.takers.get(entry, set())) - {entry}
                    return all(c in members or (c in lib and not lib[c].startswith("junk:")) for c in incoming)

                if (before_lib and after_lib and not before_lib.startswith("junk:") and not after_lib.startswith("junk:")
                        and all(entry not in protected and inner(entry) for entry in gap)
                        and functions[gap[0]].get("end", 0) and _same_block(raw, order[index - 1], order[end])):
                    for entry in gap:
                        changed |= spread(entry, "propagated:island")
                index = end

    def author_count() -> int:
        return sum(1 for e, f in functions.items() if e not in lib and not f.get("thunk"))

    fallback = ""
    if author_count() < MIN_AUTHOR and propagated:
        for entry in propagated:
            lib.pop(entry, None)
        propagated = []
        fallback = "fewer than {0} author functions after propagation: propagation undone".format(MIN_AUTHOR)
    if author_count() == 0:
        strong = all(lib.get(e, "").startswith(("ghidra:", "flirt:", "go:", "name:")) for e, f in functions.items()
                     if not f.get("thunk"))
        if not strong:
            lib = {e: "ghidra:fid" for e, f in functions.items() if f.get("fid")}
            names.clear()
            fallback = "no author function left: Ghidra's own library marks kept (old behaviour)"
    if fallback:
        notes.append(fallback)

    # write back
    for entry, f in functions.items():
        source = lib.get(entry, "")
        f["library"] = bool(source)
        if source:
            f["lib_source"] = source
        if names.get(entry) and names[entry] != f.get("name"):
            f["name"] = names[entry]
        if source:
            key = "flirt" if source.startswith("flirt:") else source
            sources[key] = sources.get(key, 0) + 1

    # 9. linked APIs: what author code reaches through library code
    depth = int(settings.get("link_depth", 4) or 0)
    linked_total = with_linked = 0
    for entry, f in functions.items():
        if f["library"] or f.get("thunk"):
            continue
        linked = _linked(program, entry, depth, go_names)
        if linked:
            f["linked_apis"] = linked
            with_linked += 1
            linked_total += len(linked)

    after = author_count()
    sample_lib = [functions[e].get("name") for e in sorted(lib) if lib[e] not in ("ghidra:fid",)][:12]
    return {
        "toolchain": toolchain, "functions": len(functions), "author_before": before, "author_after": after,
        "library_after": sum(1 for f in functions.values() if f["library"]), "sources": dict(sorted(sources.items())),
        "names_recovered": sum(1 for e in names if names[e] != functions[e].get("ghidra_name")),
        "main": "0x{0:X}".format(main) if main is not None else "", "propagated": len(propagated),
        "linked_functions": with_linked, "linked_apis": linked_total, "flirt_files": flirt_files,
        "flirt_by_file": dict(sorted(flirt_by_file.items(), key=lambda item: -item[1])),
        "go_pclntab_functions": len(go_entries), "fallback": fallback, "notes": notes, "sample_library": sample_lib,
        "seconds": round(time.monotonic() - started, 2),
    }


def _reach(program: _Program, start: int, depth: int, through: Any = None) -> List[int]:
    """Functions reachable from ``start`` within ``depth`` calls (BFS order); ``through`` limits which are expanded."""
    seen, order, frontier = {start}, [start], [start]
    for _ in range(depth):
        nxt = []
        for item in frontier:
            if through is not None and not through(item):
                continue
            for callee in sorted(program.calls.get(item, ())):
                if callee not in seen:
                    seen.add(callee)
                    order.append(callee)
                    nxt.append(callee)
        frontier = nxt
    return order


def _calls_exit(program: _Program, target: int) -> bool:
    if target in program.imports:
        return _api_name(program.imports[target]) in EXIT_NAMES
    f = program.functions.get(target)
    if f is None:
        return False
    if f.get("thunk") or int(f.get("end", target)) - target <= 8:
        return bool(program.apis.get(target, set()) & EXIT_NAMES)
    return _api_name(str(f.get("name") or "")) in EXIT_NAMES


def _find_main(program: _Program, entry: int, lib: Dict[int, str]) -> Tuple[Optional[int], List[int]]:
    """main / WinMain: the internal call just before the startup code's exit(); with the chain entry -> its caller."""
    parents: Dict[int, int] = {}
    seen, frontier = {entry}, [entry]
    order = [entry]
    for _ in range(3):
        nxt = []
        for item in frontier:
            for callee in sorted(program.calls.get(item, ())):
                if callee not in seen:
                    seen.add(callee)
                    parents[callee] = item
                    order.append(callee)
                    nxt.append(callee)
        frontier = nxt
    for function in order:
        sites = sorted(program.call_sites.get(function, ()))
        heads = [int(h) for h in program.functions[function].get("heads") or ()]
        position = {h: i for i, h in enumerate(heads)}
        for index, (head, target) in enumerate(sites):
            if not _calls_exit(program, target):
                continue
            here = position.get(head, -1)
            candidates = []
            for before_head, before_target in sites[:index]:
                if here - position.get(before_head, -99) > 16 or before_target not in program.functions:
                    continue
                f = program.functions[before_target]
                if before_target in lib or f.get("thunk") or before_target == function or _calls_exit(program, before_target):
                    continue
                candidates.append((int(f.get("end", before_target)) - before_target, before_target))
            if candidates:
                # main reaches the whole program; the CRT helpers next to it reach little
                main = max(candidates, key=lambda item: (len(_reach(program, item[1], 6)), item[0]))[1]
                chain, item = [], function
                while True:
                    chain.append(item)
                    if item == entry or item not in parents:
                        break
                    item = parents[item]
                return main, chain
    return None, []


def _compiler_helper(name: str) -> bool:
    """/GS cookie checks, CFG guards, stack probes, EH frame handlers: every function has them, they say nothing."""
    from ida_ai_malware_analyst_plugin.analysis import code_origin as co

    origin = co._classify_native(name) if name and not AUTO_NAME.match(name) else None
    return origin is not None and origin.origin == co.COMPILER


def _linked(program: _Program, entry: int, depth: int, go_names: Dict[int, str]) -> List[Dict[str, Any]]:
    """APIs reached from author function ``entry`` through library functions / thunks (up to ``depth`` calls)."""
    if depth <= 0:
        return []
    functions = program.functions
    out: Dict[str, Dict[str, Any]] = {}
    queue = deque()
    seen: Set[int] = {entry}
    for callee in sorted(program.calls.get(entry, ())):
        f = functions[callee]
        if (f.get("library") or f.get("thunk")) and not _compiler_helper(str(f.get("name") or "")):
            seen.add(callee)
            queue.append((callee, 1, callee))
    visited = 0
    while queue and visited < MAX_VISIT and len(out) < MAX_LINKED:
        item, level, first = queue.popleft()
        visited += 1
        f = functions[item]
        via = str(functions[first].get("name") or "sub_{0:X}".format(first))
        found = set(program.apis.get(item, ()))
        wrapper = _go_wrapper_api(str(f.get("name") or ""))
        if wrapper:
            found.add(wrapper)
        for api in sorted(found):
            if api in CRT_PLUMBING and not (level == 1 and f.get("thunk")):
                continue
            if api and api not in out:
                out[api] = {"api": api, "via": via, "depth": level, "direct": bool(level == 1 and f.get("thunk"))}
        name = str(f.get("name") or "")
        if level >= depth or wrapper or name.startswith(("runtime.", "runtime/")):
            continue                       # Go's runtime (allocator, scheduler) is the same for every program
        for callee in sorted(program.calls.get(item, ())):
            g = functions[callee]
            if callee not in seen and (g.get("library") or g.get("thunk")) and not _compiler_helper(str(g.get("name") or "")):
                seen.add(callee)
                queue.append((callee, level + 1, first))
    return sorted(out.values(), key=lambda item: (item["depth"], item["api"]))


def describe(stats: Dict[str, Any]) -> List[str]:
    """Report lines for the Code origin section."""
    if not stats or stats.get("enabled") is False:
        return []
    shown = ", ".join("{0} {1}".format(key, value) for key, value in (stats.get("sources") or {}).items())
    lines = ["Library identification (libid, {0}): author functions {1} -> {2} of {3}; library by source: {4}".format(
        stats.get("toolchain", "?"), stats.get("author_before", "?"), stats.get("author_after", "?"),
        stats.get("functions", "?"), shown or "none")]
    extra = []
    if stats.get("names_recovered"):
        extra.append("{0} names recovered".format(stats["names_recovered"]))
    if stats.get("main"):
        extra.append("main at {0}".format(stats["main"]))
    if stats.get("linked_functions"):
        extra.append("{0} linked APIs on {1} author functions (reached through library code)".format(
            stats.get("linked_apis", 0), stats["linked_functions"]))
    if extra:
        lines.append("  " + "; ".join(extra))
    for note in stats.get("notes") or ():
        lines.append("  note: " + str(note))
    return lines


def insert_lines(text: str, lines: Sequence[str]) -> str:
    """``lines`` at the end of the triage text's Code origin block (appended when there is none)."""
    if not lines:
        return text
    block = "\n".join("  " + line if not line.startswith("  ") else line for line in lines)
    start = text.find("Code origin (")
    if start < 0:
        return text.rstrip("\n") + "\n\n" + block.strip("\n") + "\n"
    end = text.find("\n\n", start)
    end = len(text) if end < 0 else end
    return text[:end] + "\n" + block + text[end:]
