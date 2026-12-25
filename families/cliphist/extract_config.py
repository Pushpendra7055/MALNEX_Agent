"""cliphist / Fourth Coffee: static extractor for the loader (stage 1) and the bot (stage 2).

    python -I families\\cliphist\\extract_config.py --sample FILE --out FOLDER

Every address, key, nonce, length and cipher id is read from the code patterns in the file.
Nothing is loaded or executed.
"""

from __future__ import annotations

import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from Crypto.Cipher import AES, ChaCha20  # noqa: E402
from Crypto.Util import Counter  # noqa: E402

from engine.families.static_tools import (Image, NotThisFamily, Output, classify, entropy_text, i32,  # noqa: E402
                                          main, u32)

M64 = (1 << 64) - 1
MAX_CHUNK = 64 * 1024 * 1024


# --- ciphers -------------------------------------------------------------------------------------------
def aes_ctr32(data: bytes, key: bytes, nonce: bytes) -> bytes:
    return AES.new(key, AES.MODE_CTR, counter=Counter.new(32, prefix=nonce, initial_value=0)).encrypt(data)


def siphash24(key: bytes, message: bytes) -> int:
    k0, k1 = struct.unpack("<QQ", key)
    v0, v1, v2, v3 = k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D, k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573

    def rounds(count: int) -> None:
        nonlocal v0, v1, v2, v3
        for _ in range(count):
            v0 = (v0 + v1) & M64; v1 = ((v1 << 13) | (v1 >> 51)) & M64; v1 ^= v0; v0 = ((v0 << 32) | (v0 >> 32)) & M64
            v2 = (v2 + v3) & M64; v3 = ((v3 << 16) | (v3 >> 48)) & M64; v3 ^= v2
            v0 = (v0 + v3) & M64; v3 = ((v3 << 21) | (v3 >> 43)) & M64; v3 ^= v0
            v2 = (v2 + v1) & M64; v1 = ((v1 << 17) | (v1 >> 47)) & M64; v1 ^= v2; v2 = ((v2 << 32) | (v2 >> 32)) & M64

    full = len(message) // 8 * 8
    for offset in range(0, full, 8):
        word = struct.unpack_from("<Q", message, offset)[0]
        v3 ^= word
        rounds(2)
        v0 ^= word
    word = int.from_bytes(message[full:], "little") | ((len(message) & 0xFF) << 56)
    v3 ^= word
    rounds(2)
    v0 ^= word
    v2 ^= 0xFF
    rounds(4)
    return v0 ^ v1 ^ v2 ^ v3


def siphash_ctr(data: bytes, key: bytes, nonce: bytes) -> bytes:
    stream = b"".join(struct.pack("<Q", siphash24(key, nonce + struct.pack("<Q", index)))
                      for index in range((len(data) + 7) // 8))[:len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")


#: cipher id in the dispatcher -> (name, key size, nonce size, function)
CIPHERS = {
    0: ("AES-128-CTR", 16, 12, aes_ctr32),
    1: ("AES-128-CTR", 16, 12, aes_ctr32),
    2: ("ChaCha20", 32, 12, lambda data, key, nonce: ChaCha20.new(key=key, nonce=nonce).encrypt(data)),
    3: ("SipHash-2-4-CTR", 16, 8, siphash_ctr),
}


def destuff(data: bytes, take: int, skip: int, size: int) -> bytes:
    """Keep `take` bytes, drop `skip`, repeat; return the first `size` kept bytes."""
    period = take + skip
    rows = (size + take - 1) // take
    out = bytearray(rows * take)
    for column in range(take):
        lane = data[column:rows * period:period]
        out[column:column + take * len(lane):take] = lane
    return bytes(out[:size])


# --- stage 1 -------------------------------------------------------------------------------------------
_CHUNK = re.compile(rb"\x48\x8D\x15(....)\x41\xB8(....)\x41\xB9(....)\xC7\x44\x24\x20(....)\xE8", re.S)


def open_hidden_section(image: Image, take_skip: List[Tuple[int, int]]) -> Optional[Dict[str, Any]]:
    """The loader finds one section by an 8-byte name stored in data; the XOR key sits right before that name."""
    prologues = (b"\x48\x83\xEC", b"\x48\x81\xEC", b"\x56", b"\x57", b"\x53", b"\x55", b"\x41\x54", b"\x41\x55", b"\x41\x56", b"\x41\x57", b"\x48\x89")
    for name, start, _vsize, raw, _execute in image.sections:
        if len(name.rstrip(b"\0")) != 8 or not raw:
            continue
        for _other, data_start, _v, data, _x in image.sections:
            offset = data.find(name)
            if offset < 16:
                continue
            key = data[offset - 16:offset]
            targets = set()
            for region_start, region in ((s, r) for _n, s, _vs, r, execute in image.sections if execute):
                for match in re.finditer(rb"\xE8(....)", region, re.S):
                    target = region_start + match.end() + i32(match.group(1))
                    if start <= target < start + len(raw):
                        targets.add(target - start)
            best = None
            for take, skip in take_skip:
                size = len(raw) // (take + skip) * take
                clear = destuff(raw, take, skip, size)
                stream = (key * (size // 16 + 1))[:size]
                clear = (int.from_bytes(clear, "little") ^ int.from_bytes(stream, "little")).to_bytes(size, "little")
                inside = [t for t in targets if t < size]
                good = sum(clear[t:t + 8].startswith(prologues) for t in inside)
                if inside and good * 2 >= len(inside) and (best is None or good > best[0]):
                    best = (good, take, skip, clear, len(inside))
            if best:
                return {"section": name.decode("latin-1"), "address": start, "key": key, "take": best[1], "skip": best[2],
                        "code": best[3], "validated": "{0}/{1} call targets are function starts".format(best[0], best[4])}
    return None


def _strides(raw: bytes) -> List[Tuple[int, int]]:
    """take/skip candidates from the strongest byte period of the padded section."""
    sample = raw[:24576]
    scored = []
    for period in range(8, 161):
        same = sum(a == b for a, b in zip(sample[:-period], sample[period:]))
        scored.append((same / max(1, len(sample) - period), period))
    scored.sort(reverse=True)
    return [(take, period - take) for _score, period in scored[:6] for take in (1, 2, 3, 4) if period > take]


def loader_chunks(image: Image) -> List[Dict[str, Any]]:
    chunks = []
    for address, match, raw, start in image.find(_CHUNK):
        source = address + 7 + i32(match.group(1))
        size, take, skip = u32(match.group(2)), u32(match.group(3)), u32(match.group(4))
        if not (0 < size <= MAX_CHUNK and 0 < take <= 64 and 0 < skip <= 4096):
            continue
        after = match.end() + 4
        window = raw[after:after + 90]
        key = re.search(rb"\x48\x8D\x05(....)", window, re.S)
        nonce = re.search(rb"\x4C\x8D\x15(....)", window, re.S)
        ident = re.search(rb"\xB9(....)|\x31\xC9", window, re.S)
        # `41 B9 imm32` (mov r9d) contains B9 too: take the first B9 that has no REX.B prefix
        for candidate in re.finditer(rb"\xB9(....)|\x31\xC9", window, re.S):
            if candidate.start() == 0 or window[candidate.start() - 1] != 0x41:
                ident = candidate
                break
        if not (key and nonce and ident):
            continue
        base = start + after
        chunks.append({"address": address, "source": source, "size": size, "take": take, "skip": skip,
                       "cipher": u32(ident.group(1)) if ident.group(1) else 0,
                       "key_at": base + key.end() + i32(key.group(1)), "nonce_at": base + nonce.end() + i32(nonce.group(1))})
    return chunks


def loader_strings(image: Image) -> Tuple[List[Dict[str, Any]], int, Dict[str, str]]:
    """AES-CTR string table: the decryptor loads its key and nonce by address; each call passes source and length."""
    decryptors: Dict[int, Tuple[bytes, bytes]] = {}
    pattern = re.compile(rb"\x4C\x8D\x0D(....)\x48\x8D\x05(....)\x48\x89\x44\x24\x20\xE8", re.S)
    calls = [(address, address + 5 + i32(match.group(1)), raw, start)
             for address, match, raw, start in image.find(re.compile(rb"\xE8(?=(....))", re.S))]
    count: Dict[int, int] = {}
    for _address, target, _raw, _start in calls:
        count[target] = count.get(target, 0) + 1
    for address, match, _raw, _start in image.find(pattern):
        owner = [target for target in count if target <= address < target + 0x200]
        key = image.read(address + 7 + i32(match.group(1)), 16)
        nonce = image.read(address + 14 + i32(match.group(2)), 12)
        if owner and len(key) == 16 and len(nonce) == 12:
            decryptors[max(owner, key=lambda target: (count[target], target))] = (key, nonce)
    lea_rdx, size_r8 = re.compile(rb"\x48\x8D\x15(....)", re.S), re.compile(rb"\x41\xB8(....)", re.S)
    found, unresolved, used = [], 0, {}

    def decode(address: int, raw: bytes, start: int, pair: Tuple[bytes, bytes], lea: Any, length: Any) -> bool:
        window = raw[max(0, address - start - 64):address - start]
        base = address - len(window)
        sources, sizes = list(lea.finditer(window)), list(length.finditer(window))
        size = u32(sizes[-1].group(1)) if sizes else 0
        if not sources or not 0 < size <= 65536:
            return False
        source = image.read(base + sources[-1].end() + i32(sources[-1].group(1)), size)
        clear = aes_ctr32(source, *pair) if len(source) == size else b""
        text = entropy_text(clear)
        if text is None and len(clear) == 16:
            text = "{" + str(uuid.UUID(bytes_le=clear)).upper() + "}"
        if text is not None:
            found.append({"address": "0x{0:X}".format(address), "value": text})
        return text is not None

    for address, target, raw, start in calls:
        pair = decryptors.get(target)
        if pair is None:
            continue
        used[target] = pair
        if decode(address, raw, start, pair, lea_rdx, size_r8):
            continue
        # a wrapper passes its own (source, length) arguments on: decode at the wrapper's callers instead
        results: List[bool] = []
        for wrapper in sorted((item for item in count if address - 0x400 < item < address), reverse=True):
            results = [decode(a, r, s, pair, lea_rdx, size_r8) for a, t, r, s in calls if t == wrapper]
            if any(results):
                break
        unresolved += 0 if any(results) else 1
    keys = {"0x{0:X}".format(where): "key={0} nonce={1}".format(k.hex(), n.hex()) for where, (k, n) in used.items()}
    return found, unresolved, keys

def extract_stage1(image: Image, chunks: List[Dict[str, Any]], output: Output) -> None:
    output.result["stage"] = "loader"
    config = output.result["config"]
    payload, detail = b"", []
    for chunk in chunks:
        cipher = CIPHERS.get(chunk["cipher"])
        if cipher is None:
            output.note("chunk at 0x{0:X}: unknown cipher id {1}".format(chunk["address"], chunk["cipher"]))
            return
        name, key_size, nonce_size, decrypt = cipher
        rows = (chunk["size"] + chunk["take"] - 1) // chunk["take"]
        packed = image.read(chunk["source"], rows * (chunk["take"] + chunk["skip"]))
        stuffed = destuff(packed, chunk["take"], chunk["skip"], chunk["size"])
        key, nonce = image.read(chunk["key_at"], key_size), image.read(chunk["nonce_at"], nonce_size)
        if len(packed) < (rows - 1) * (chunk["take"] + chunk["skip"]) + 1 or len(key) != key_size or len(nonce) != nonce_size:
            output.note("chunk at 0x{0:X}: source, key or nonce lies outside the file".format(chunk["address"]))
            return
        payload += decrypt(stuffed, key, nonce)
        detail.append({"code": "0x{0:X}".format(chunk["address"]), "source": "0x{0:X}".format(chunk["source"]), "size": chunk["size"],
                       "take": chunk["take"], "skip": chunk["skip"], "cipher": name, "key": key.hex(), "nonce": nonce.hex()})
    config["chunks"] = detail
    is_pe = payload[:2] == b"MZ" and b"PE\0\0" in payload[:4096]
    if is_pe:
        output.payload("stage2.bin", payload, "pe", " + ".join(item["cipher"] for item in detail) + " over de-stuffed chunks")
    else:
        output.payload("stage2_unverified.bin", payload, "data", "chunks decrypted, no PE header")
        output.note("the joined chunks do not start with a PE header: a key, cipher or order differs in this build")

    code_sections = [raw for _n, _s, _v, raw, execute in image.sections if execute]
    named = [raw for name, _s, _v, raw, _x in image.sections
             if len(name.rstrip(b"\0")) == 8 and any(name in other for _on, _os, _ov, other, _ox in image.sections)]
    hidden = open_hidden_section(image, [pair for raw in named for pair in _strides(raw)]) if code_sections and named else None
    if hidden:
        image.patch(hidden["address"], hidden["code"])
        config["hidden_code"] = {"section": hidden["section"], "address": "0x{0:X}".format(hidden["address"]), "xor_key": hidden["key"].hex(),
                                 "take": hidden["take"], "skip": hidden["skip"], "check": hidden["validated"]}
        output.payload("hidden_code.bin", hidden["code"], "code", "de-stuff + 16-byte XOR")
    else:
        output.note("hidden helper section not opened: loader strings cannot be decoded")
    strings, unresolved, keys = loader_strings(image)
    config["loader_strings"], config["loader_string_keys"] = strings, keys
    if unresolved:
        output.note("{0} loader string call sites did not decode to text".format(unresolved))
    if is_pe:
        second = extract_stage2(Image(payload), output)
        config["stage2"] = second
        for key in ("c2", "mutexes"):
            config[key] = second.get(key, [])
        output.result["complete"] = bool(hidden and strings and second.get("c2"))


# --- stage 2 -------------------------------------------------------------------------------------------
def char_strings(image: Image) -> Tuple[List[Tuple[int, str]], int]:
    """Per-character decoders: plain[j] = ror8(c[j], j % modulus + 1) ^ (j * mul + add)."""
    cache: Dict[int, Optional[Tuple[int, int, int, int, int]]] = {}

    def call_target(address: int, code: bytes, skip: int = 0) -> Optional[int]:
        position = code.find(b"\xE8", skip)
        while 0 <= position <= len(code) - 5:
            target = address + position + 5 + i32(code[position + 1:position + 5])
            section = image.section_of(target)
            if section and section[4]:
                return target
            position = code.find(b"\xE8", position + 1)
        return None

    def describe(function: int) -> Optional[Tuple[int, int, int, int, int]]:
        code = image.read(function, 160)
        short, long = re.search(rb"\x48\x83\x7C\x24\x28(.)", code, re.S), re.search(rb"\x48\x81\x7C\x24\x28(....)", code, re.S)
        if not (short or long):
            return None
        size = u32(long.group(1)) if long and (not short or long.start() < short.start()) else short.group(1)[0]
        wide, narrow = re.search(rb"\x66\x8B\x0C", code), re.search(rb"(?<!\x66)\x8A\x0C", code)
        if not (wide or narrow) or not 0 < size <= 8192:
            return None
        inner = call_target(function, code)
        if inner is None:
            return None
        body = image.read(inner, 200)
        modulus = re.search(rb"\xB9(....)\x31\xD2\x48\xF7\xF1", body, re.S)
        keyfn = call_target(inner, body)
        if modulus is None or keyfn is None:
            return None
        key = image.read(keyfn, 60)
        mul, add = re.search(rb"\x6B\xC0(.)", key, re.S), re.search(rb"\x05(....)", key, re.S)
        if not (mul and add):
            return None
        return size, 2 if wide and (not narrow or wide.start() < narrow.start()) else 1, u32(modulus.group(1)), mul.group(1)[0], u32(add.group(1))

    found, failed = [], 0
    for address, match, _raw, _start in image.find(re.compile(rb"\x48\x8D\x0D(....)\xE8(....)", re.S)):
        function = address + 12 + i32(match.group(2))
        if function not in cache:
            cache[function] = describe(function)
        shape = cache[function]
        if shape is None:
            continue
        size, width, modulus, mul, add = shape
        source = image.read(address + 7 + i32(match.group(1)), size * width)
        if len(source) < size * width or not 0 < modulus <= 8:
            failed += 1
            continue
        clear = bytearray()
        for index, value in enumerate(source[::width]):
            turn = (index % modulus + 1) & 7
            clear.append((((value >> turn) | (value << (8 - turn))) & 0xFF) ^ ((index * mul + add) & 0xFF))
        text = entropy_text(bytes(clear))
        if text is None:
            failed += 1
        else:
            found.append((address, text))
    return found, failed


_SBOX: List[int] = []


def _sbox() -> List[int]:
    if not _SBOX:
        p = q = 1
        table = [0] * 256
        while True:
            p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
            q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF
            if q & 0x80:
                q ^= 0x09
            table[p] = (q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)) & 0xFF ^ 0x63
            if p == 1:
                break
        table[0] = 0x63
        _SBOX.extend(table)
    return _SBOX


def key_from_round1(schedule: bytes) -> Optional[bytes]:
    """The AES-128 key from a schedule stored from round 1 on; checked against round 2."""
    if len(schedule) < 32:
        return None
    box = _sbox()

    def core(word: bytes, rcon: int) -> bytes:
        turned = bytes(box[b] for b in word[1:] + word[:1])
        return bytes([turned[0] ^ rcon]) + turned[1:]

    def xor(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    one = [schedule[i:i + 4] for i in range(0, 16, 4)]
    two = [xor(one[0], core(one[3], 2))]
    for index in range(1, 4):
        two.append(xor(two[-1], one[index]))
    if b"".join(two) != schedule[16:32]:
        return None
    tail = [xor(one[i], one[i - 1]) for i in range(1, 4)]
    return xor(one[0], core(tail[2], 1)) + b"".join(tail)


def aes_strings(image: Image) -> Tuple[List[Tuple[int, str]], int, str]:
    """Inline AES-128-CTR strings: lea r8,nonce / mov edx,len / call; source is copied to the stack just before."""
    sites = list(image.find(re.compile(rb"\x4C\x8D\x05(....)\xBA(....)\xE8(....)", re.S)))
    keys: Dict[int, Optional[bytes]] = {}
    loads = re.compile(rb"(?:\x48\x8B|\x66\x8B|\x0F\x10|\x0F\x28|\x8B|\x8A|\x0F\xB6|\x0F\xB7|\xF2\x0F\x10|\xF3\x0F\x10|\xF3\x0F\x6F|\x66\x0F\x6F)"
                       rb"[\x05\x0D\x15\x1D\x25\x2D\x35\x3D](....)", re.S)
    found, failed, previous, used = [], 0, {}, ""
    for address, match, raw, start in sites:
        function = address + 17 + i32(match.group(3))
        if function not in keys:
            body = image.read(function, 1024)
            keys[function] = None
            for table in re.finditer(rb"\x0F\x28[\x05\x0D\x15\x1D](....)", body, re.S):
                keys[function] = key_from_round1(image.read(function + table.end() + i32(table.group(1)), 32))
                if keys[function]:
                    break
        key, size = keys[function], u32(match.group(2))
        if key is None or not 0 < size <= 4096:
            continue
        used = key.hex()
        nonce_at = address + 7 + i32(match.group(1))
        nonce = image.read(nonce_at, 8)
        home = image.section_of(nonce_at)
        low = max(previous.get(start, start), address - 1200)
        previous[start] = address + 17
        window = raw[low - start:address - start]
        spots = [low + item.end() + i32(item.group(1)) for item in loads.finditer(window)]
        spots = sorted({spot for spot in spots if home and home[1] <= spot < home[1] + home[2] and spot != nonce_at})
        text = None
        for spot in spots:
            source = image.read(spot, size)
            if len(source) == size and len(nonce) == 8:
                counter = Counter.new(64, prefix=nonce, initial_value=0)
                text = entropy_text(AES.new(key, AES.MODE_CTR, counter=counter).encrypt(source))
                if text is not None:
                    break
        if text is None:
            failed += 1
        else:
            found.append((address, text))
    return found, failed, used


def extract_stage2(image: Image, output: Output) -> Dict[str, Any]:
    first, failed_first = char_strings(image)
    second, failed_second, key = aes_strings(image)
    texts = [text for _address, text in first + second]
    groups = classify(texts)
    config: Dict[str, Any] = {"c2": groups.get("domains", []) + groups.get("urls", []), "mutexes": groups.get("mutexes", []),
                              "string_counts": {"per_char": len(first), "aes": len(second),
                                                "undecoded": failed_first + failed_second}}
    if key:
        config["string_aes_key"] = key
    for name in ("registry", "paths", "commands"):
        if groups.get(name):
            config[name] = groups[name]
    config["strings"] = [{"address": "0x{0:X}".format(address), "value": text, "decoder": decoder}
                         for decoder, items in (("per_char", first), ("aes", second)) for address, text in items]
    if failed_first or failed_second:
        output.note("stage 2: {0} per-character and {1} AES string sites did not decode to text".format(failed_first, failed_second))
    return config


def extract(data: bytes, output: Output) -> None:
    image = Image(data)
    chunks = loader_chunks(image)
    if chunks:
        extract_stage1(image, chunks, output)
        return
    config = extract_stage2(image, output)
    if not config["strings"]:
        raise NotThisFamily("no chunk loader and no string decoder of this family found")
    output.result["stage"] = "bot"
    output.result["config"] = config
    output.result["complete"] = bool(config["c2"])


if __name__ == "__main__":
    sys.exit(main("cliphist", extract))