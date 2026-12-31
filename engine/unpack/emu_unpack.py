"""Emulated unpacking of known packers ([EMULATED], behind the isolation gate). The program itself is NOT run.

Speakeasy emulates only the packer's stub. A code hook watches every instruction inside the image; when execution
reaches a page of the image that the stub has rewritten (a different section than the entry point, or far from it),
that is the original entry point (OEP): the emulation stops there, before one instruction of the unpacked program runs.
The image memory at that moment is rebuilt into a PE (memory layout, OEP as the entry point, the import table rebuilt
from the API addresses the stub wrote into the IAT) and handed to the static pipeline as an unpacked child case.

Runs only when ``emulation.enabled`` and ``emulation.auto_unpack`` are true (the analyst's standing consent for this step,
given in config or the UI's Settings) and the host passes the same gate as any emulation. Never for virtualizing
protectors (Themida, VMProtect, ...): their code stays virtualized after the stub.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TAG = "[EMULATED]"
#: images of an older emulator are made again (2: a jump into a page with a few planted bytes is not the OEP)
EMU_VERSION = 2
#: packers whose stub restores the original code in the image (UPX too: when upx -d refuses a modified file)
UNPACKABLE = ("UPX", "ASPack", "MPRESS", "Petite", "NsPack", "PECompact", "MaskPE", "Perplex", "y0da Crypter", "WWPack",
              "Upack", "PEBundle", "generic packer", "NeoLite", "Simple Pack", "Shrinker", "Y0da Protector")
SECONDS = 240                  # the whole worker
RUN_SECONDS = 150              # Speakeasy's own limit for the run
MAX_IMAGE_INSTRUCTIONS = 60_000_000
MIN_STUB_INSTRUCTIONS = 200    # the stub must have done some work before a jump counts as the OEP
FAR_FROM_EP = 0x2000
PAGE = 0x1000
#: bytes of a page the stub must have rewritten before a jump into it counts as the OEP. A few patched bytes (ASPack
#: plants a ``ret`` at the start of .text before it decompresses it) are the stub's own helper, not the program.
MIN_CHANGED = 256
#: the only APIs a packer stub needs (loading, memory, decompression, plain system facts). Any other call (files,
#: registry, network, processes, threads, ...) is not a stub restoring code: the emulation stops at it.
STUB_APIS = frozenset(name.lower() for name in (
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "GetModuleHandleA",
    "GetModuleHandleW", "GetModuleHandleExA", "GetModuleHandleExW", "GetModuleFileNameA", "GetModuleFileNameW",
    "VirtualAlloc", "VirtualAllocEx", "VirtualFree", "VirtualProtect", "VirtualProtectEx", "VirtualQuery", "LdrLoadDll",
    "LdrGetProcedureAddress", "LdrGetDllHandle", "NtProtectVirtualMemory", "NtAllocateVirtualMemory",
    "NtFreeVirtualMemory", "ZwProtectVirtualMemory", "ZwAllocateVirtualMemory", "ZwFreeVirtualMemory",
    "RtlDecompressBuffer", "RtlMoveMemory", "RtlZeroMemory", "RtlFillMemory", "memcpy", "memmove", "memset",
    "HeapAlloc", "HeapFree", "HeapReAlloc", "HeapCreate", "GetProcessHeap", "RtlAllocateHeap", "RtlFreeHeap",
    "LocalAlloc", "LocalFree", "GlobalAlloc", "GlobalFree", "FlushInstructionCache", "NtFlushInstructionCache",
    "GetVersion", "GetVersionExA", "GetVersionExW", "GetSystemInfo", "GetNativeSystemInfo", "GetTickCount",
    "GetLastError", "SetLastError", "IsBadReadPtr", "IsBadWritePtr", "IsBadCodePtr", "GetCurrentProcess",
    "GetCurrentProcessId", "GetCommandLineA", "GetCommandLineW", "lstrlenA", "lstrlenW", "lstrcmpiA", "lstrcpyA"))
MAX_BYTES = 64 * 1024 * 1024


def known_packer(data: bytes) -> str:
    """The first packer of UNPACKABLE named by the section table, or ""."""
    from ida_ai_malware_analyst_plugin.analysis.packing import PACKER_SIGNATURES
    import pefile

    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception:
        return ""
    for section in pe.sections:
        family = PACKER_SIGNATURES.get(section.Name.rstrip(b"\0").decode("latin-1").strip().lower())
        if family in UNPACKABLE:
            return family
    return ""


def allowed(config: Dict[str, Any], sample: Path, confirm: str = "") -> Tuple[bool, str, Any]:
    """(may run, why not, gate result). The analyst's consent: ``confirm``, the full SHA-256 of this sample (one run,
    run_triage.py --emulate-unpack), or emulation.auto_unpack (every sample of this step)."""
    from engine.unpack import gate

    settings = config.get("emulation") if isinstance(config.get("emulation"), dict) else {}
    digest = hashlib.sha256(Path(sample).read_bytes()).hexdigest()
    if confirm:
        if confirm.strip().lower() != digest:
            return False, "the confirmation names another sample", None
    elif settings.get("auto_unpack") is not True:
        return False, "emulation.auto_unpack is off (Settings: unpack known packers by emulation)", None
    result = gate.check(config, Path(sample), digest)
    if not result.allowed:
        return False, "emulation gate: " + "; ".join(result.reasons), result
    return True, "", result


# --- the worker (a child process: bounded, killed on timeout) --------------------------------------------------------

def _speakeasy_config() -> Dict[str, Any]:
    from speakeasy.config import get_default_config_dict

    value = get_default_config_dict()
    value["runs"].update(exports=False, children=False)          # the stub of the main image only
    value["limits"].update(per_run_time=RUN_SECONDS, api_calls=200_000, api_loop_calls=100_000)
    value["code"]["coverage"] = False
    value["memory"].update(accesses=False, strings=False, final_contents=False, freed_regions=False)
    value["memory"]["dynamic_code_contents"]["enabled"] = False
    return value


def emulate_to_oep(data: bytes) -> Dict[str, Any]:
    """Emulate the stub until the OEP. ``{"status", "oep_rva", "base", "dump", "symbols", "instructions"}``."""
    import pefile
    from speakeasy import Speakeasy

    pe = pefile.PE(data=data, fast_load=True)
    emulator = Speakeasy(config=_speakeasy_config(), auto_mount=False)
    module = emulator.load_module(data=data)
    base, size = int(module.base), int(module.image_size)
    spans = [(base + s.VirtualAddress, base + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData, 1),
              s.Name.rstrip(b"\0").decode("latin-1")) for s in pe.sections]
    original = emulator.mem_read(base, size)
    entry = base + int(module.ep)

    def section_of(address: int) -> str:
        return next((name for start, end, name in spans if start <= address < end), "")

    entry_section = section_of(entry)
    state: Dict[str, Any] = {"count": 0, "page": -1, "oep": 0, "dump": b"", "started": time.monotonic()}

    seen: Dict[int, Tuple[bytes, int]] = {}

    def changed(page: int) -> int:
        """How many bytes of this page differ from the loaded image (cached while the page stays the same)."""
        at = page - base
        now, before = bytes(emulator.mem_read(page, PAGE)), original[at:at + PAGE]
        if page in seen and seen[page][0] == now:
            return seen[page][1]
        count = 0 if now == before else sum(1 for a, b in zip(now, before) if a != b)
        seen[page] = (now, count)
        return count

    def hook(emu: Any, address: int, _size: int, *_rest: Any) -> None:
        state["count"] += 1
        if state["count"] > MAX_IMAGE_INSTRUCTIONS or time.monotonic() - state["started"] > RUN_SECONDS:
            emulator.stop()
            return
        page = address & ~(PAGE - 1)
        if page == state["page"]:
            return
        state["page"] = page
        section = section_of(address)
        if section == entry_section and abs(address - entry) <= FAR_FROM_EP:
            return
        rewritten = changed(page)
        if rewritten and rewritten < MIN_CHANGED:
            return   # code the stub planted (a few bytes): its own helper, still the stub at work
        if rewritten and state["count"] >= MIN_STUB_INSTRUCTIONS:
            # written by the stub, now executed: the unpacked program starts here. Stop before it runs.
            state["oep"] = address
            state["dump"] = emulator.mem_read(base, size)
            emulator.stop()
        elif section != entry_section:
            # code of the file as it is on disk, outside the stub: not a packer stub at work (or the program itself).
            # Never emulate it: stop here.
            state["refused"] = "execution reached unmodified code at RVA 0x{0:X} ({1})".format(address - base, section or "-")
            emulator.stop()

    def api(emu: Any, name: str, func: Any, argv: Any) -> Any:
        short = str(name).rpartition(".")[2].lower()
        if short not in STUB_APIS:
            state["refused"] = "the stub called {0}: not a packer stub at work".format(name)
            emulator.stop()
            return 0
        return func(argv) if func is not None else 1

    emulator.add_api_hook(api, module="*", api_name="*")
    emulator.add_code_hook(hook, begin=base, end=base + size)
    error = ""
    try:
        emulator.run_module(module)
    except Exception as exc:   # an emulation fault: no OEP was reached
        error = "{0}: {1}".format(type(exc).__name__, str(exc)[:200])
    symbols: Dict[int, Tuple[str, str]] = {}
    try:
        for address, (dll, name) in emulator.get_symbols().items():
            symbols[int(address)] = (str(dll), str(name))
        for address, name in emulator.get_api_symbols().items():
            if "." in str(name) and int(address) not in symbols:
                dll, _dot, api = str(name).partition(".")
                symbols[int(address)] = (dll, api)
    except Exception:
        pass
    if not state["oep"]:
        why = state.get("refused") or error
        return {"status": "no OEP reached" + (" ({0})".format(why) if why else ""), "instructions": state["count"]}
    return {"status": "oep", "oep_rva": state["oep"] - base, "base": base, "dump": state["dump"], "symbols": symbols,
            "instructions": state["count"], "entry_section": entry_section, "oep_section": section_of(state["oep"])}


def _iat(dump: bytes, symbols: Dict[int, Tuple[str, str]], width: int) -> List[Tuple[int, List[Tuple[int, str, str]]]]:
    """Runs of IAT slots: [(first slot rva, [(slot rva, dll, api)])], one run per DLL."""
    fmt = "<Q" if width == 8 else "<I"
    runs: List[Tuple[int, List[Tuple[int, str, str]]]] = []
    current: List[Tuple[int, str, str]] = []
    for at in range(0, len(dump) - width + 1, width):
        value = struct.unpack_from(fmt, dump, at)[0]
        hit = symbols.get(value)
        if hit and (not current or (current[-1][0] + width == at and current[-1][1].lower() == hit[0].lower())):
            current.append((at, hit[0], hit[1]))
            continue
        if len(current) >= 1:
            runs.append((current[0][0], current))
        current = [(at, hit[0], hit[1])] if hit else []
    if current:
        runs.append((current[0][0], current))
    return runs


def _filler(block: bytes) -> bool:
    """Alignment padding / CFG thunk space: nearly all 0x00 or 0xCC."""
    return bool(block) and block.count(0) + block.count(0xCC) >= 0.98 * len(block)


def _split_code(image: bytearray, source: Any, oep_rva: int, slots: Any) -> int:
    """Packers merge the program's sections into one (UPX0): code, read-only data and data. Split it at the first page
    after the OEP that holds IAT slots (where .rdata / .idata start), so only the code part is executable; padding
    pages at the end of the code go with the data. Returns the code's own size (to its last byte that is not padding),
    0 when the section is left as it is."""
    oep = next((section for section in source.sections if section.VirtualAddress <= oep_rva <
                section.VirtualAddress + max(section.Misc_VirtualSize, section.SizeOfRawData)), None)
    if oep is None:
        return 0
    start, end = oep.VirtualAddress, oep.VirtualAddress + max(oep.Misc_VirtualSize, oep.SizeOfRawData)
    end = min(end, len(image))
    pages = sorted({slot & ~(PAGE - 1) for slot in slots if oep_rva < slot < end and (slot & ~(PAGE - 1)) > oep_rva})
    cut = pages[0] if pages else end
    while cut - PAGE > oep_rva and _filler(bytes(image[cut - PAGE:cut])):
        cut -= PAGE
    last = cut
    while last > oep_rva and image[last - 1] in (0, 0xCC):
        last -= 1
    code_size = (last - start + 15) & ~15
    if cut >= end:
        return code_size
    header = struct.unpack_from("<I", image, 0x3C)[0]
    count, optional = struct.unpack_from("<H", image, header + 6)[0], struct.unpack_from("<H", image, header + 20)[0]
    table = header + 24 + optional
    if table + 40 * (count + 1) > min(source.OPTIONAL_HEADER.SizeOfHeaders, source.sections[0].VirtualAddress):
        return 0   # no room for one more section header
    index = list(source.sections).index(oep)
    at = table + 40 * (index + 1)
    image[at + 40:table + 40 * (count + 1)] = image[at:table + 40 * count]
    image[at:at + 40] = struct.pack("<8sIIIIIIHHI", b".rdata", end - cut, cut, end - cut, cut, 0, 0, 0, 0, 0xC0000040)
    struct.pack_into("<I", image, table + 40 * index + 8, cut - start)   # the code part's virtual size
    struct.pack_into("<H", image, header + 6, count + 1)
    return code_size


def rebuild(data: bytes, dump: bytes, base: int, oep_rva: int, symbols: Dict[int, Tuple[str, str]]) -> Tuple[bytes, int]:
    """A PE from the memory image: file layout = memory layout, OEP entry, a new import table. (bytes, imports)."""
    import pefile

    source = pefile.PE(data=data, fast_load=True)
    width = 8 if source.FILE_HEADER.Machine == 0x8664 else 4
    entry_rva = source.OPTIONAL_HEADER.AddressOfEntryPoint   # the stub's entry point
    image = bytearray(dump)
    headers = data[:source.OPTIONAL_HEADER.SizeOfHeaders]
    image[:len(headers)] = headers
    directories = source.OPTIONAL_HEADER.DATA_DIRECTORY
    #: what the unpacked program still needs from the original headers: resources, exceptions, TLS
    needed = [(directories[index].VirtualAddress, directories[index].VirtualAddress + directories[index].Size)
              for index in (2, 3, 9) if directories[index].Size]
    stub = None   # the stub's own section (code, packed data, its import table and load config): zeroed. When the
    #             # packer keeps the program's resources / exceptions / TLS in it (NsPack), it is kept as plain data
    for section in source.sections:
        start, end = section.VirtualAddress, section.VirtualAddress + max(section.Misc_VirtualSize, section.SizeOfRawData)
        if start <= entry_rva < end and not start <= oep_rva < end:
            stub = (start, min(end, len(image)))
            if not any(a < end and b > start for a, b in needed):
                image[stub[0]:stub[1]] = bytes(stub[1] - stub[0])
    runs = _iat(bytes(image), symbols, width)
    code_size = _split_code(image, source, oep_rva, {slot for _first, items in runs for slot, _dll, _api in items})

    # import table appended after the image: descriptors, name tables (INT), hint/name entries, DLL names
    table_rva = len(image)
    descriptors = bytearray()
    body = bytearray()
    body_rva = table_rva + 20 * (len(runs) + 1)
    patches: List[Tuple[int, int]] = []
    pointer = "<Q" if width == 8 else "<I"
    for first, slots in runs:
        names = []
        for slot, _dll, api in slots:
            names.append(body_rva + len(body))
            body += b"\0\0" + api.encode("ascii", "replace") + b"\0"
            if len(body) % 2:
                body += b"\0"
        dll_rva = body_rva + len(body)
        body += slots[0][1].encode("ascii", "replace") + (b"" if slots[0][1].lower().endswith(".dll") else b".dll") + b"\0"
        while len(body) % width:
            body += b"\0"
        int_rva = body_rva + len(body)
        for name in names:
            body += struct.pack(pointer, name)
        body += b"\0" * width
        descriptors += struct.pack("<IIIII", int_rva, 0, 0, dll_rva, first)
        patches += [(slot, name) for (slot, _d, _a), name in zip(slots, names)]
    descriptors += b"\0" * 20
    blob = bytes(descriptors + body)
    for slot, name in patches:   # the IAT as a file on disk holds the name entries; the loader rewrites them
        struct.pack_into(pointer, image, slot, name)
    alignment = source.OPTIONAL_HEADER.SectionAlignment or PAGE
    padded = blob + b"\0" * (-len(blob) % alignment)
    image += padded

    rebuilt = pefile.PE(data=bytes(image), fast_load=True)
    rebuilt.OPTIONAL_HEADER.FileAlignment = alignment
    rebuilt.OPTIONAL_HEADER.ImageBase = base
    rebuilt.OPTIONAL_HEADER.AddressOfEntryPoint = oep_rva
    rebuilt.OPTIONAL_HEADER.SizeOfImage = len(image)
    rebuilt.OPTIONAL_HEADER.CheckSum = 0
    sections = rebuilt.sections
    from ida_ai_malware_analyst_plugin.analysis.packing import PACKER_SIGNATURES

    for number, section in enumerate(sections):
        end = sections[number + 1].VirtualAddress if number + 1 < len(sections) else len(image)
        start = section.VirtualAddress
        named = section.Name.rstrip(b"\0").decode("latin-1").strip().lower() in PACKER_SIGNATURES
        if start <= oep_rva < end:   # the unpacked program's code
            section.Name, section.Characteristics = b".text\0\0\0", 0x60000020
            section.PointerToRawData, section.SizeOfRawData = start, max(0, end - start)
            section.Misc_VirtualSize = min(code_size, section.SizeOfRawData) if code_size else section.SizeOfRawData
            continue
        if stub is not None and start == stub[0]:
            section.Name, section.Characteristics = b".stub\0\0\0", 0xC0000040
        elif named:   # a packer's section name on the unpacked program's data: data, not code
            section.Name = ".data{0}".format(number)[:8].encode("ascii").ljust(8, b"\0")
            section.Characteristics = 0xC0000040
        section.PointerToRawData = section.VirtualAddress
        section.SizeOfRawData = max(0, end - section.VirtualAddress)
        section.Misc_VirtualSize = max(section.Misc_VirtualSize, section.SizeOfRawData)
        section.Characteristics |= 0x40000000   # readable
    sections[-1].Characteristics |= 0x40000000
    directories = rebuilt.OPTIONAL_HEADER.DATA_DIRECTORY
    directories[1].VirtualAddress, directories[1].Size = (table_rva, len(descriptors)) if runs else (0, 0)
    # relocations (loaded at its base already), load config, bound imports, IAT, delay imports: the stub's, or not
    # valid any more
    for index in (5, 10, 11, 12, 13):
        directories[index].VirtualAddress, directories[index].Size = 0, 0
    return bytes(rebuilt.write()), sum(len(slots) for _f, slots in runs)


def _worker() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--confirm", default="")
    options = parser.parse_args()
    from engine.config import load_config

    config, case, out = load_config(), Path(options.case), Path(options.out)
    sample = case / "sample.bin"
    ok, why, _gate = allowed(config, sample, options.confirm)   # checked again in the process that emulates
    if not ok:
        out.with_suffix(".json").write_text(json.dumps({"status": "refused: " + why}), encoding="utf-8")
        return 2
    data = sample.read_bytes()
    found = emulate_to_oep(data)
    result = {key: value for key, value in found.items() if key not in ("dump", "symbols")}
    if found.get("status") == "oep":
        image, imports = rebuild(data, found["dump"], found["base"], found["oep_rva"], found["symbols"])
        out.write_bytes(image)
        result.update(imports=imports, size=len(image))
    out.with_suffix(".json").write_text(json.dumps(result), encoding="utf-8")
    return 0


# --- the pipeline step --------------------------------------------------------------------------------------------

def auto(config: Dict[str, Any], case: Path, packer: str, confirm: str = "") -> Dict[str, Any]:
    """Emulated unpack of the case's sample (a child process). ``{"status", "unpacked"?, ...}``; never raises."""
    import tempfile

    from engine.unpack import static_unpack
    from ida_ai_malware_analyst_plugin.analysis import layers as peeler

    case = Path(case)
    sample = case / "sample.bin"
    # an image an earlier, confirmed run rebuilt is data: reusing it executes nothing, so it needs no new consent
    earlier = [item for item in static_unpack.load_index(case) if item.get("method") == "emulated"]
    if earlier and earlier[-1].get("emu") == EMU_VERSION and (case / static_unpack.FOLDER / str(earlier[-1].get("file"))).is_file():
        return {"status": "unpacked (earlier run)", "packer": packer, "unpacked": dict(
            earlier[-1], path=str(case / static_unpack.FOLDER / str(earlier[-1].get("file")))),
            "tag": str(earlier[-1].get("tag") or TAG)}
    try:
        if sample.stat().st_size > MAX_BYTES:
            return {"status": "skipped: larger than {0} MiB".format(MAX_BYTES >> 20), "packer": packer}
        ok, why, gate_result = allowed(config, sample, confirm)
    except Exception as exc:
        return {"status": "skipped: {0}".format(exc), "packer": packer}
    if not ok:
        return {"status": "skipped: " + why, "packer": packer}
    tag = getattr(gate_result, "tag", TAG) if gate_result is not None else TAG
    if earlier:
        static_unpack.forget(case, "emulated")
    work = Path(tempfile.mkdtemp(prefix="malnex_emuunpack_"))
    out = work / "image.bin"
    try:
        try:
            subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "--case", str(case), "--out", str(out)]
                           + (["--confirm", confirm] if confirm else []),
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=SECONDS)
        except subprocess.TimeoutExpired:
            return {"status": "failed: emulation timed out after {0} s".format(SECONDS), "packer": packer, "tag": tag}
        try:
            result = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            result = {"status": "failed: the emulation worker wrote no result"}
        result.update(packer=packer, tag=tag)
        if result.get("status") != "oep" or not out.is_file():
            result["status"] = "failed: " + str(result.get("status"))
            return result
        image = out.read_bytes()
        if peeler.pe_header(image) is None:
            result["status"] = "failed: the rebuilt image is not a PE"
            return result
        entry = static_unpack.register(case, image, "emulated", "{0} stub emulated to the OEP 0x{1:X} ({2} imports rebuilt)".format(
            packer, int(result.get("oep_rva") or 0), result.get("imports", 0)), tag=tag, extra={"emu": EMU_VERSION})
        result.update(status="unpacked", unpacked=entry)
        return result
    finally:
        import shutil

        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "engine" / "vendor"))
    sys.exit(_worker())
