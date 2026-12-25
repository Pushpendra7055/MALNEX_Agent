"""Side-loaded DLL loaders: static extractor for two separate families that share a technique, not code.

    python -I families\\sideload_loader\\extract_config.py --sample FILE --out FOLDER

rust_vmstub           exports are stubs whose targets a small arithmetic VM computes; runs a side-by-side file.
xmllite_downloader    C/C++ downloader with rolling-XOR strings and an XORed JSON config at the end of the file.

Every key, constant, address and length is read from the code patterns in the file.
Nothing is loaded or executed: the VM here is a few lines of Python arithmetic over the file's bytes.
"""

from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from engine.families.static_tools import (MASK64, Image, NotThisFamily, Output, classify, entropy_text,  # noqa: E402
                                          i32, main, u32, u64)

#: exports that belong to a DLL applications load by name: the file is a stand-in for it
STAND_INS = {
    "xmllite.dll": {"CreateXmlReader", "CreateXmlWriter", "CreateXmlReaderInputWithEncodingName"},
    "nvsmartmax.dll": {"NvSmartMaxNotifyAppHWND"},
    "vulkan-1.dll": {"vkEnumerateInstanceVersion", "vkCreateInstance", "vkGetInstanceProcAddr"},
    "version.dll": {"GetFileVersionInfoA", "GetFileVersionInfoSizeW", "VerQueryValueW"},
    "winmm.dll": {"timeGetTime", "PlaySoundW", "waveOutOpen"},
    "dbghelp.dll": {"MiniDumpWriteDump", "SymInitialize", "StackWalk64"},
    "wtsapi32.dll": {"WTSEnumerateSessionsW", "WTSQuerySessionInformationW"},
    "userenv.dll": {"GetUserProfileDirectoryW", "CreateEnvironmentBlock"},
    "cryptbase.dll": {"SystemFunction036"},
}


#: created by Windows itself; checked by the sample, not an indicator
SYSTEM_MUTEXES = {"Global\\_MSIExecute"}


def exports(image: Image) -> List[Tuple[str, int]]:
    try:
        image.pe.parse_data_directories(directories=[0])
        return [((item.name or b"#%d" % item.ordinal).decode("latin-1"), image.base + item.address)
                for item in image.pe.DIRECTORY_ENTRY_EXPORT.symbols][:4096]
    except Exception:
        return []


def stand_ins(names: List[str]) -> List[str]:
    return [dll for dll, known in STAND_INS.items() if known & set(names)]


def shellcode_runners(image: Image) -> List[str]:
    """VirtualAlloc(RW) -> VirtualProtect(PAGE_EXECUTE_READ) -> call of the same register."""
    pattern = re.compile(rb"\x41\xB8\x00\x30\x00\x00.{0,24}?\x41\xB9\x04\x00\x00\x00\xFF\x15.{4,60}?\x41\xB8\x20\x00\x00\x00"
                         rb".{0,8}?\xFF\x15.{4,16}?\x48\x89[\xC1\xD9\xF1\xF9\xE9]\xFF[\xD0-\xD7]", re.S)
    return ["0x{0:X}".format(address) for address, _m, _r, _s in image.find(pattern)]


# --- rust_vmstub ---------------------------------------------------------------------------------------
def find_vm(image: Image) -> Optional[Tuple[int, int, Dict[int, str]]]:
    """(interpreter address, opcode bias, opcode -> operator), all read from the interpreter's code."""
    head = re.compile(rb"\x44\x0F\xB6\x14\x11\x44\x32\x54\x11\x01\x41\x0F\xB6\xFA\x83\xC7(.)\x83\xFF(.)", re.S)
    for address, match, raw, start in image.find(head):
        offset = address - start
        before = raw[max(0, offset - 64):offset]
        table = list(re.finditer(rb"\x4C\x8D\x0D(....)", before, re.S))
        entry = before.rfind(b"\x56\x57")
        if not table or entry < 0:
            continue
        origin = address - len(before)
        table_at = origin + table[-1].end() + i32(table[-1].group(1))
        operators = {b"\x49\x01": "add", b"\x4C\x01": "add", b"\x49\x29": "sub", b"\x49\x31": "xor", b"\x49\x21": "and",
                     b"\x49\x09": "or", b"\x4C\x0F\xAF": "mul"}
        meaning = {}
        for index in range(match.group(2)[0] + 1):
            entry_bytes = image.read(table_at + 4 * index, 4)
            if len(entry_bytes) < 4:
                break
            handler = image.read(table_at + i32(entry_bytes), 4)
            meaning[index] = next((name for code, name in operators.items() if handler.startswith(code)), "nop")
        bias = struct.unpack("b", match.group(1))[0]
        if len(set(meaning.values()) - {"nop"}) >= 3:
            return origin + entry, bias, meaning
    return None


def run_vm(code: bytes, slots: Dict[int, int], bias: int, meaning: Dict[int, str]) -> List[int]:
    """Evaluate 5-byte steps (opcode = byte0 ^ byte1, destination, left, right). Returns the slots written, in order."""
    written = []
    for offset in range(0, len(code) - 4, 5):
        operator = meaning.get(((code[offset] ^ code[offset + 1]) + bias) & 0xFF, "nop")
        if operator == "nop":
            continue
        target, left, right = code[offset + 2] & 0x7F, slots.get(code[offset + 3] & 0x7F), slots.get(code[offset + 4] & 0x7F)
        if left is None or right is None:
            slots.pop(target, None)
            continue
        slots[target] = {"add": left + right, "sub": left - right, "mul": left * right, "xor": left ^ right,
                         "and": left & right, "or": left | right}[operator] & MASK64
        written.append(target)
    return written


def stub_target(image: Image, address: int, vm: Tuple[int, int, Dict[int, str]], pointers: Dict[int, int]) -> Optional[int]:
    """Where an export stub goes: pointer slot, two 64-bit keys and a bytecode blob."""
    code = image.read(address, 96)
    slot = re.search(rb"\x48\x8B\x05(....)", code, re.S)
    keys = [u64(item.group(1)) for item in re.finditer(rb"\x48\xB8(.{8})", code, re.S)]
    blob = re.search(rb"\x48\x8D\x0D(....)\xBA(....)\xE8(....)", code, re.S)
    if not (slot and blob and len(keys) >= 2):
        return None
    if address + blob.end() + i32(blob.group(3)) != vm[0]:
        return None
    pointer = pointers.get(address + slot.end() + i32(slot.group(1)))
    steps = u32(blob.group(2))
    if pointer is None or not 0 < steps <= 64:
        return None
    slots = {0: pointer, 1: keys[0], 2: keys[1]}
    written = run_vm(image.read(address + blob.start() + 7 + i32(blob.group(1)), steps * 5), slots, vm[1], vm[2])
    return slots[written[-1]] if written else None


def pointer_table(image: Image, vm: Tuple[int, int, Dict[int, str]]) -> Dict[int, int]:
    """Slot address -> stored value, from the routine that masks every function pointer and stores it in .data."""
    for address, match, raw, start in image.find(re.compile(rb"\x48\x8D\x0D(....)\x4C\x8D\x84\x24(....)\xBA(....)\xE8(....)", re.S)):
        steps = u32(match.group(3))
        if address + match.end() - match.start() + i32(match.group(4)) != vm[0] or not 8 <= steps <= 1024:
            continue
        frame = u32(match.group(2))
        low = max(0, address - start - steps * 48)
        before, slots = raw[low:address - start], {}
        for item in re.finditer(rb"(?:\x48\x8D\x05(....))?\x48[\xB8\xB9](.{8})(?:\x48\x31\xC8|\x48\x33\xC1)?\x48\x89\x84\x24(....)", before, re.S):
            offset = u32(item.group(3)) - frame
            if offset % 8 or not 0 <= offset < 128 * 8:
                continue
            value = u64(item.group(2))
            if item.group(1):
                value ^= start + low + item.start() + 7 + i32(item.group(1))
            slots[offset // 8] = value & MASK64
        written = sorted(set(run_vm(image.read(address + 7 + i32(match.group(1)), steps * 5), slots, vm[1], vm[2])))
        after = address + match.end() - match.start()
        tail = raw[after - start:after - start + steps * 48]
        stores = sorted({after + item.end() + i32(item.group(1))
                         for item in re.finditer(rb"[\x48\x4C]\x89[\x05\x0D\x15\x1D\x25\x2D\x35\x3D](....)", tail, re.S)})
        stores = [item for item in stores if (image.section_of(item) or (b"", 0, 0, b"", True))[4] is False]
        # results are written in slot order and stored in address order
        written = written[-len(stores):] if stores else []
        if len(written) == len(stores) and stores:
            return {store: slots[index] for store, index in zip(stores, written)}
    return {}


def rust_vmstub(image: Image, names: List[Tuple[str, int]], output: Output) -> bool:
    vm = find_vm(image)
    if vm is None:
        return False
    config = output.result["config"]
    output.result["stage"] = "rust_vmstub"
    pointers = pointer_table(image, vm)
    resolved = {name: stub_target(image, address, vm, pointers) for name, address in names}
    config["vm"] = {"interpreter": "0x{0:X}".format(vm[0]), "operators": {str(k): v for k, v in vm[2].items()}, "pointer_slots": len(pointers)}
    code = [(start, start + size) for _n, start, size, _r, execute in image.sections if execute]
    good = {name: value for name, value in resolved.items() if value is not None and any(a <= value < b for a, b in code)}
    config["export_targets"] = {name: "0x{0:X}".format(value) for name, value in good.items()}
    if len(good) < len(resolved):
        output.note("{0} of {1} export stubs not resolved".format(len(resolved) - len(good), len(resolved)))
    suffixes = []
    for value in sorted(set(good.values())):
        body = image.read(value, 0x800)
        for item in re.finditer(rb"\x48\x8D\x15(....)", body, re.S):
            size = re.search(rb"\x41\xB8(....)", body[item.end():item.end() + 16], re.S)
            if size and 2 <= u32(size.group(1)) <= 64:
                text = entropy_text(image.read(value + item.end() + i32(item.group(1)), u32(size.group(1))))
                if text and re.match(r"^[\w .\\-]*\.\w{1,8}$", text) and text not in suffixes:
                    suffixes.append(text)
    config["payload_file"] = ["<this DLL's path without its extension>" + s if s.startswith(".") else s for s in suffixes]
    config["shellcode_runners"] = shellcode_runners(image)
    if suffixes:
        output.note("the payload is a separate side-by-side file ({0}): get it from the same folder; it is not inside this DLL".format(", ".join(suffixes)))
    output.result["complete"] = bool(good and suffixes)
    return True


# --- xmllite_downloader --------------------------------------------------------------------------------
def rolling(source: bytes, seed: int, mul: int) -> bytes:
    return bytes(value ^ ((seed + index * mul) & 0xFF) for index, value in enumerate(source))


def rolling_strings(image: Image) -> Tuple[List[Dict[str, Any]], int, List[Dict[str, Any]]]:
    """plain[i] = c[i + 1] ^ (c[0] + i * mul + add); called functions (byte and wide) plus inlined copies."""
    sites = [(address, address + 5 + i32(match.group(1)), raw, start)
             for address, match, raw, start in image.find(re.compile(rb"\xE8(?=(....))", re.S))]
    targets = sorted({item[1] for item in sites})
    decoders: Dict[int, Tuple[int, int, int]] = {}
    for address, match, raw, start in image.find(re.compile(rb"\x6B\xC8(.)\x80\xC1(.)\x02\xCB(.{1,3})", re.S)):
        owners = [target for target in targets if address - 0x60 <= target <= address]
        if owners:
            wide = b"\x66" in raw[address - start + 8:address - start + 14] and match.group(3)[0] == 0x0F
            decoders[owners[-1]] = (match.group(1)[0], match.group(2)[0], 2 if wide else 1)
    if not decoders:
        return [], 0, []
    referenced = sorted({address + match.end() - match.start() + i32(match.group(1))
                         for address, match, _r, _s in image.find(re.compile(rb"[\x48\x4C]\x8D[\x05\x0D\x15\x1D\x25\x2D\x35\x3D](....)", re.S))})
    found: Dict[Tuple[int, int], Dict[str, Any]] = {}
    failed = 0
    # a decoder that takes an index: cmp ecx,last / length and pointer read from two parallel tables
    indexed = set()
    for target, (mul, add, width) in decoders.items():
        body = image.read(target, 0x60)
        last = re.search(rb"\x83\xF9(.)\x77", body, re.S)
        tables = [u32(item.group(1)) for item in re.finditer(rb"\x4F\x8B[\x8C\x9C]\xC1(....)", body, re.S)]
        if not last or len(tables) != 2:
            continue
        indexed.add(target)
        for index in range(last.group(1)[0] + 1):
            first, second = (image.read(image.base + table + 8 * index, 8) for table in tables)
            if len(first) < 8 or len(second) < 8:
                break
            length, source = sorted((u64(first), u64(second)))
            block = image.read(source, length) if 2 <= length <= 4096 else b""
            text = entropy_text(rolling(block[1:], block[0] + add, mul)) if len(block) == length and block else None
            if text is None:
                failed += 1
            else:
                found[(source, width)] = {"address": "0x{0:X}".format(source), "value": text, "decoder": "table[{0}]".format(index),
                                          "length": "exact"}
    for address, target, raw, start in sites:
        if target not in decoders or target in indexed:
            continue
        mul, add, width = decoders[target]
        window = raw[max(0, address - start - 48):address - start]
        base = address - len(window)
        # only bytes after the previous call belong to this one
        cut = max((item.end() for item in re.finditer(rb"\xE8....", window, re.S) if base + item.end() <= address
                   and base + item.end() + i32(item.group()[1:]) in decoders), default=0)
        lea = [item for item in re.finditer(rb"\x48(\x8D|\x8B)\x15(....)", window, re.S) if item.start() >= cut]
        size = [item for item in re.finditer(rb"\x41\xB8(....)", window, re.S) if item.start() >= cut]
        if not lea:
            failed += 1
            continue
        source = base + lea[-1].end() + i32(lea[-1].group(2))
        if lea[-1].group(1) == b"\x8B":
            pointer = image.read(source, 8)
            source = u64(pointer) if len(pointer) == 8 else 0
        length, exact = (u32(size[-1].group(1)), True) if size else (0, False)
        if not exact:  # length held in a register: the array ends where the next referenced item starts, minus padding
            following = next((item for item in referenced if item > source), source + 256)
            block = image.read(source, min(256, following - source))
            length = (len(block.rstrip(b"\0")) + width - 1) // width
        block = image.read(source, length * width)
        if not 2 <= length <= 4096 or len(block) != length * width:
            failed += 1
            continue
        text = entropy_text(rolling(block[::width][1:], block[0] + add, mul))
        if text is None and not exact:
            clear = rolling(block[::width][1:], block[0] + add, mul)
            head = re.match(rb"[\x20-\x7e]{4,}", clear)
            text = head.group().decode("ascii") if head and len(head.group()) >= len(clear) - 8 else None
        if text is None and not exact:  # lea r8d,[reg+n]: the length is n plus a small register value
            near_size = [item for item in re.finditer(rb"[\x44\x45]\x8D[\x40-\x47](.)|\x45\x8D\x44\x24(.)", window, re.S) if item.start() >= cut]
            least = (near_size[-1].group(1) or near_size[-1].group(2))[0] if near_size else 0
            for size_try in range(least + 8, least - 1, -1) if 4 <= least < 128 else ():
                block = image.read(source, size_try * width)
                text = entropy_text(rolling(block[::width][1:], block[0] + add, mul)) if len(block) == size_try * width else None
                if text and len(text) == size_try - 1:
                    break
                text = None
        if text is None:
            failed += 1
        elif (source, width) not in found or exact:
            found[(source, width)] = {"address": "0x{0:X}".format(address), "value": text, "decoder": "wide" if width == 2 else "byte",
                                      "length": "exact" if exact else "inferred"}
    # {pointer u64, length u32, 0} records walked in a loop, and wrappers called with (source, length) in rcx/rdx
    plain = [item for target, item in decoders.items() if target not in indexed and item[2] == 1]
    known = {source for source, _width in found}
    data_ranges = [(start, start + len(raw)) for _n, start, _v, raw, execute in image.sections if not execute]
    candidates: List[Tuple[int, int, int]] = []
    for _name, start, _size, raw, execute in image.sections:
        if execute:
            continue
        for offset in range(-start % 8, len(raw) - 15, 8):
            source, length, zero = struct.unpack_from("<QII", raw, offset)
            if zero == 0 and 5 <= length <= 256 and any(a <= source < b for a, b in data_ranges):
                candidates.append((source, length, start + offset))
    wrappers = {item for address, target, _r, _s in sites if target in decoders and target not in indexed
                for item in targets if 0 < address - item <= 0x20 and b"\x48\x8B\xD1" in image.read(item, address - item)}
    for address, target, raw, start in sites:
        if target in wrappers:
            window = raw[max(0, address - start - 24):address - start]
            lea = list(re.finditer(rb"\x48\x8D\x0D(....)", window, re.S))
            if lea:
                source = address - len(window) + lea[-1].end() + i32(lea[-1].group(1))
                following = next((item for item in referenced if item > source), source + 64)
                candidates.append((source, len(image.read(source, min(64, following - source)).rstrip(b"\0")), address))
    for source, length, where in candidates:
        for mul, add, _width in plain:
            block = image.read(source, length)
            if source in known or length < 5 or len(block) != length:
                continue
            text = entropy_text(rolling(block[1:], block[0] + add, mul))
            if text and len(text) == length - 1:
                known.add(source)
                found[(source, 1)] = {"address": "0x{0:X}".format(where), "value": text, "decoder": "record", "length": "exact"}
    multipliers = {item[0] for item in decoders.values()}
    inline = re.compile(rb"\x6B\xC8(.)\x80(\xC1|\xE9)(.)\x32\x8C\x16(....).{1,12}?\x48\x8D\x42\x01\x48\x83\xF8(.)", re.S)
    near = re.compile(rb"\x48\x8D\x05(....)|\x4C\x8D\x05(....)", re.S)
    short = re.compile(rb"\x6B\xC8(.)\x80(\xC1|\xE9)(.)\x42\x32\x0C\x02.{1,12}?\x48\x8D\x42\x01\x48\x83\xF8(.)", re.S)
    for pattern in (inline, short):
        for address, match, raw, start in image.find(pattern):
            if match.group(1)[0] not in multipliers:
                continue
            seed = match.group(3)[0] if match.group(2) == b"\xC1" else -match.group(3)[0]
            if pattern is inline:
                source, count = image.base + u32(match.group(4)), match.group(5)[0]
            else:
                window = raw[max(0, address - start - 24):address - start]
                lea = list(near.finditer(window))
                if not lea or lea[-1].group(2) is None:
                    failed += 1
                    continue
                source, count = address - len(window) + lea[-1].end() + i32(lea[-1].group(2)), match.group(4)[0]
            text = entropy_text(rolling(image.read(source, count - 1), seed, match.group(1)[0]))
            if text is None:
                failed += 1
            else:
                found[(source, 1)] = {"address": "0x{0:X}".format(address), "value": text, "decoder": "inline", "length": "exact"}
    detail = [{"function": "0x{0:X}".format(where), "mul": mul, "add": add, "wide": width == 2} for where, (mul, add, width) in sorted(decoders.items())]
    return [found[key] for key in sorted(found)], failed, detail


def tail_config(image: Image) -> Optional[Dict[str, Any]]:
    """[config][length u16] near the end of the file; plain JSON or XORed with a 16-byte key taken from the code."""
    keys: List[bytes] = [b"\0" * 16]
    for address, match, _raw, _start in image.find(re.compile(rb"\x4C\x8D\x05(....)(?:\x48\x8B\xC1|\x8B\xC1)\x83\xE0\x0F\x42\x8A\x04\x00\x30\x04", re.S)):
        keys.append(image.read(address + 7 + i32(match.group(1)), 16))
    for address, match, _raw, _start in image.find(re.compile(rb"\x4C\x8D\x05(....).{0,8}?\x83\xE0\x0F.{0,4}?\x8A\x04.{0,3}?\x30\x04", re.S)):
        keys.append(image.read(address + 7 + i32(match.group(1)), 16))
    data = image.data
    # a signature or padding may follow the config, so walk back from the end
    for end in range(len(data), max(16, len(data) - 65536), -1):
        length = data[end - 2] | data[end - 1] << 8
        if not 0xC <= length <= 0x1000 or end - 2 - length < 0:
            continue
        first = data[end - 2 - length]
        for key in keys:
            if len(key) != 16 or first ^ key[0] != 0x7B:
                continue
            block = data[end - 2 - length:end - 2]
            clear = bytes(value ^ key[index & 15] for index, value in enumerate(block))
            try:
                values = json.loads(clear.decode("utf-8").rstrip("\0 \r\n"))
            except (UnicodeDecodeError, ValueError):
                continue
            if isinstance(values, dict):
                return {"offset": end - 2 - length, "length": length, "key": key.hex() if any(key) else "", "values": values}
    return None


def api_table(image: Image) -> Tuple[List[Dict[str, Any]], str]:
    """Records {hash u32, module u32, slot u32} with the slot counting up from 0, resolved with the vendored hash code."""
    from ida_ai_malware_analyst_plugin.analysis import deobfuscation

    best: List[Tuple[int, int, int]] = []
    for _name, start, _size, raw, execute in image.sections:
        if execute:
            continue
        for offset in range(0, len(raw) - 48, 4):
            run: List[Tuple[int, int, int]] = []
            while offset + 12 * len(run) + 12 <= len(raw) and len(run) < 512:
                value, module, slot = struct.unpack_from("<III", raw, offset + 12 * len(run))
                if slot != len(run) or module > 15 or value < 0x10000:
                    break
                run.append((value, module, start + offset + 12 * len(run)))
            if len(run) > max(5, len(best)):
                best = run
    if not best:
        return [], ""
    names, scores = deobfuscation.known_api_names(), []
    for algorithm in deobfuscation.HASH_ALGORITHMS:
        hashes = {}
        for name in names:
            dll, func = name.split("!", 1)
            try:
                hashes.setdefault(deobfuscation.hash_api(dll, func, algorithm), name)
            except Exception:
                break
        hits = [hashes.get(value) for value, _module, _at in best]
        scores.append((sum(hit is not None for hit in hits), algorithm, hits))
    count, algorithm, hits = max(scores, key=lambda item: item[0])
    if count < 2:
        algorithm, hits = "", [None] * len(best)
    return [{"address": "0x{0:X}".format(at), "hash": "0x{0:08X}".format(value), "module_id": module, "api": hit}
            for (value, module, at), hit in zip(best, hits)], algorithm


def xmllite_downloader(image: Image, output: Output) -> bool:
    strings, failed, decoders = rolling_strings(image)
    config_block = tail_config(image)
    if len(strings) < 4 and not (config_block and decoders):
        return False
    config = output.result["config"]
    output.result["stage"] = "xmllite_downloader"
    config["string_decoders"] = decoders
    texts = [item["value"] for item in strings]
    groups = classify(texts)
    mutexes = groups.pop("mutexes", [])
    config["mutexes"] = [name for name in mutexes if name not in SYSTEM_MUTEXES]
    config.update(groups)
    listed = [item["value"] for item in strings if item["decoder"] == "record"]
    config["process_and_service_list"] = [text for text in listed if not text.lower().endswith((".dll", ".sys"))]
    config["driver_files"] = [text for text in texts if text.lower().endswith(".sys")]
    if config_block:
        values = config_block["values"]
        config["embedded_config"] = config_block
        config["c2"] = [str(value) for value in values.values() if isinstance(value, str) and re.match(r"(?i)^https?://", value)]
        config["user_agent"] = str(values.get("a", ""))
        config["group"] = str(values.get("g", ""))
    else:
        output.note("no embedded JSON config at the end of the file: this copy may be unconfigured or cut short")
        config["c2"] = []
    table, algorithm = api_table(image)
    if table:
        config["api_hashes"] = {"algorithm": algorithm, "entries": table}
        unknown = sum(item["api"] is None for item in table)
        if unknown:
            output.note("{0} of {1} API hashes not resolved".format(unknown, len(table)))
    config["strings"] = strings
    if failed:
        output.note("{0} encoded-string call sites take a run-time source (tables and wrappers are decoded separately)".format(failed))
    output.result["complete"] = bool(config["c2"] and strings)
    return True


def extract(data: bytes, output: Output) -> None:
    image = Image(data)
    names = exports(image)
    if not (rust_vmstub(image, names, output) or xmllite_downloader(image, output)):
        raise NotThisFamily("neither the VM export stubs nor the rolling-XOR strings with a tail config are present")
    output.result["config"]["exports"] = [name for name, _address in names][:64]
    output.result["config"]["stands_in_for"] = stand_ins([name for name, _address in names])


if __name__ == "__main__":
    sys.exit(main("sideload_loader", extract))