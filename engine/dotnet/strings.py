"""Static decryption of protected strings in .NET code. Pattern matching over IL; sample code is never run.

A *decoder* is a method of the assembly that takes the encoded text / id and returns a string, and whose IL
shows a known transform. Its constants, literals and static arrays (keys, IVs, salts) are read from the IL,
and our own implementation of the transform is tried on the literal arguments of every call to it. A result
is kept only when it is readable text (block ciphers must also have valid padding).

Covered: Base64 (inline and in helpers, optionally reversed), hex, XOR with a constant / repeating key / index,
RC4, AES (CBC / ECB; literal, MD5 / SHA hashed, or PBKDF2 keys; IV literal, prefixed, or after an HMAC as in
AsyncRAT-style settings), DES / 3DES (needs pycryptodome), byte-array string tables XORed with index and constant,
and ConfuserEx constants in "normal" mode. Not covered: ConfuserEx dynamic / x86 mode, .NET Reactor, Eazfuscator,
SmartAssembly, Babel and other protectors with a virtual machine or keys computed from the running assembly.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from ida_ai_malware_analyst_plugin.analysis import ciphers
from ida_ai_malware_analyst_plugin.analysis import deobfuscation as deob

from engine.dotnet import il

MAX_RESULTS = 2000
MAX_SITES = 3000
MAX_KEYS = 40
MAX_CIPHERTEXT = 1 << 20
TIME_BUDGET = 25.0


@dataclass(frozen=True)
class Decoded:
    value: str
    algorithm: str
    decoder: str           # method that decodes ("" for an inline Base64)
    method: str            # method that uses the string
    offset: int            # file offset of the literal / call
    encoded: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"value": self.value[:2000], "algorithm": self.algorithm, "decoder": self.decoder, "method": self.method,
                "offset": "0x{0:X}".format(self.offset), "encoded": self.encoded[:120]}


# -- text checks -----------------------------------------------------------------------------------------

def _text(blob: bytes) -> Optional[str]:
    """Readable text in UTF-8 or UTF-16LE, else ``None``."""
    if not blob or len(blob) > MAX_CIPHERTEXT:
        return None
    attempts = ["utf-8"]
    if len(blob) % 2 == 0 and blob[1::2].count(0) * 2 >= len(blob) // 2:
        attempts.insert(0, "utf-16-le")
    for encoding in attempts:
        try:
            text = blob.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text and all(char.isprintable() or char in "\r\n\t" for char in text):
            return text
    return None


def _convincing(texts: Sequence[str]) -> bool:
    """A set of outputs that is language / identifiers / paths rather than lucky bytes."""
    long_enough = [text for text in texts if len(text) >= 4]
    if not long_enough:
        return False
    good = [text for text in long_enough if deob.looks_like_text(text)]
    return len(good) * 10 >= len(long_enough) * 7 and sum(len(text) for text in good) >= 6


def _b64(text: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", text)
    if len(compact) < 4 or len(compact) % 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
        return None
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        return None


def _hex(text: str) -> Optional[bytes]:
    compact = re.sub(r"[\s\-:]", "", text)
    if len(compact) < 4 or len(compact) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", compact):
        return None
    return bytes.fromhex(compact)


# -- what a decoder's IL says -----------------------------------------------------------------------------

@dataclass
class Traits:
    calls: Set[str]
    opcodes: Set[str]
    ints: List[int]
    texts: List[str]
    arrays: List[bytes]

    def has(self, pattern: str) -> bool:
        return any(re.search(pattern, name) for name in self.calls)


def _traits(module: il.Module, method: il.Method) -> Traits:
    """The method, its own helpers (two levels) and its type's constructors."""
    chosen: List[il.Method] = []
    queue: List[Tuple[il.Method, int]] = [(method, 0)]
    while queue and len(chosen) < 12:
        item, depth = queue.pop(0)
        if item in chosen:
            continue
        chosen.append(item)
        if depth < 2:
            for op in item.ops:
                if op.name in ("call", "callvirt", "newobj"):
                    own = module.own_method(op.value)
                    if own is not None and own.size < 4000:
                        queue.append((own, depth + 1))
    chosen += [item for item in module.methods.values()
               if item.owner == method.owner and item.name in (".ctor", ".cctor") and item not in chosen][:4]
    calls: Set[str] = set()
    opcodes: Set[str] = set()
    ints: List[int] = []
    texts: List[str] = []
    arrays: List[bytes] = []
    for item in chosen:
        constructor = item.name in (".ctor", ".cctor")
        if not constructor or item is method:
            opcodes.update(op.name for op in item.ops)
        calls.update(module.calls(item))
        arrays += module.arrays_in(item)
        for op in item.ops:
            value = op.value
            if op.name == "ldsfld":
                value = module.static_values.get(op.value)
            if isinstance(value, bytes):
                arrays.append(value)
            elif isinstance(value, str):
                texts.append(value)
            elif isinstance(value, int) and op.name in ("ldc", "ldsfld"):
                ints.append(value)
    unique = lambda items: list(dict.fromkeys(items))  # noqa: E731
    return Traits(calls, opcodes, unique(ints), unique(texts), unique(arrays))


@dataclass(frozen=True)
class Site:
    method: str
    offset: int
    args: Tuple[Any, ...]


def _call_sites(module: il.Module) -> Dict[int, List[Site]]:
    """Own-method index -> calls whose arguments are all literals (or static fields holding one)."""
    sites: Dict[int, List[Site]] = {}
    total = 0
    for method in module.methods.values():
        for position, op in enumerate(method.ops):
            if op.name not in ("call", "callvirt"):
                continue
            target = module.own_method(op.value)
            if target is None or not target.params or len(target.params) > 4 or not set(target.params) & {"string", "int"}:
                continue
            args: List[Any] = []
            for source in reversed(method.ops[max(0, position - len(target.params)):position]):
                value = module.static_values.get(source.value) if source.name == "ldsfld" else (
                    source.value if source.name in ("ldstr", "ldc") else None)
                if value is None or isinstance(value, bytes):
                    break
                args.insert(0, value)
            if len(args) != len(target.params):
                continue
            sites.setdefault(target.index, []).append(Site(method.full, op.offset, tuple(args)))
            total += 1
            if total >= MAX_SITES:
                return sites
    return sites


# -- transforms --------------------------------------------------------------------------------------------

Transform = Tuple[str, Callable[[bytes], Optional[bytes]]]


def _key_material(traits: Traits, extra_texts: Iterable[str]) -> List[Tuple[str, bytes]]:
    out: List[Tuple[str, bytes]] = [("static array", item) for item in traits.arrays if 1 <= len(item) <= 256]
    for text in list(traits.texts) + [item for item in extra_texts if item not in traits.texts]:
        if not 1 <= len(text) <= 256:
            continue
        out.append(("literal", text.encode("utf-8")))
        decoded = _b64(text)
        if decoded:
            out.append(("Base64 literal", decoded))
        if traits.has(r"UnicodeEncoding|Encoding::get_Unicode"):
            out.append(("UTF-16 literal", text.encode("utf-16-le")))
    seen: Set[bytes] = set()
    return [item for item in out if not (item[1] in seen or seen.add(item[1]))][:MAX_KEYS]


def _block_keys(traits: Traits, material: List[Tuple[str, bytes]], sizes: Tuple[int, ...]) -> Iterator[Tuple[str, bytes, bytes]]:
    """(how, key, derived IV or b"")."""
    if traits.has(r"Rfc2898DeriveBytes"):
        salts = [blob for _how, blob in material if len(blob) >= 8] or [b""]
        rounds = [value for value in traits.ints if 2 <= value <= 1000000 and value not in (128, 192, 256)] + [1000]
        digest = "sha256" if traits.has(r"HashAlgorithmName::get_SHA256") else "sha1"
        for how, secret in material:
            for salt in salts:
                if salt == secret:
                    continue
                for count in list(dict.fromkeys(rounds))[:4]:
                    for size in sizes:
                        stream = hashlib.pbkdf2_hmac(digest, secret, salt, count, size + 16)
                        yield "PBKDF2 ({0}, {1} rounds)".format(how, count), stream[:size], stream[size:]
        return
    for how, secret in material:
        if traits.has(r"MD5"):
            digest = hashlib.md5(secret).digest()
            for size in sizes:
                if size == 16:
                    yield "MD5 of " + how, digest, b""
                elif size == 24:
                    yield "MD5 of " + how, digest + digest[:8], b""
                elif size == 32:
                    yield "MD5 of " + how, digest[:15] + digest + b"\0", b""   # Array.Copy at 0 and 15
                    yield "MD5 of " + how, digest + digest, b""
        for name in ("SHA256", "SHA1", "SHA512", "SHA384"):
            if traits.has(name):
                digest = hashlib.new(name.lower(), secret).digest()
                for size in sizes:
                    if len(digest) >= size:
                        yield "{0} of {1}".format(name, how), digest[:size], b""
        if len(secret) in sizes:
            yield how, secret, b""


def _unpad(blob: bytes, size: int) -> Optional[bytes]:
    pad = blob[-1] if blob else 0
    return blob[:-pad] if 1 <= pad <= size and blob[-pad:] == bytes([pad]) * pad else None


def _aes(blob: bytes, key: bytes, mode: str, iv: bytes) -> Optional[bytes]:
    if not blob or len(blob) % 16:
        return None
    try:
        # last block first: wrong keys stop here
        tail = ciphers.aes_decrypt(blob[-16:], key, mode, blob[-32:-16] if len(blob) >= 32 and mode == "cbc" else iv)
        if _unpad(tail, 16) is None:
            return None
        return _unpad(ciphers.aes_decrypt(blob, key, mode, iv), 16)
    except ValueError:
        return None


def _des(blob: bytes, key: bytes, mode: str, iv: bytes) -> Optional[bytes]:
    try:
        from Crypto.Cipher import DES, DES3
    except ImportError:
        return None
    if not blob or len(blob) % 8:
        return None
    try:
        module = DES if len(key) == 8 else DES3
        cipher = module.new(key, module.MODE_ECB) if mode == "ecb" else module.new(key, module.MODE_CBC, iv[:8])
        return _unpad(cipher.decrypt(blob), 8)
    except ValueError:
        return None


def _cipher_transforms(traits: Traits, extra_texts: Iterable[str]) -> Iterator[Transform]:
    material = _key_material(traits, extra_texts)
    plans = []
    if traits.has(r"(Aes|Rijndael)[A-Za-z]*::"):
        plans.append(("AES", (32, 16, 24), 16, _aes))
    if traits.has(r"TripleDES[A-Za-z]*::"):
        plans.append(("3DES", (24, 16), 8, _des))
    if traits.has(r"Cryptography\.DES[A-Za-z]*::"):
        plans.append(("DES", (8,), 8, _des))
    for name, sizes, block, function in plans:
        ivs = [blob[:block] for _how, blob in material if len(blob) >= block][:8]
        for how, key, derived in _block_keys(traits, material, sizes):
            label = "{0}-{{0}} key: {1}".format(name, how)
            for iv in ([derived[:block]] if derived else []) + ivs + [b"\0" * block]:
                yield label.format("CBC"), lambda b, k=key, v=iv, f=function: f(b, k, "cbc", v)
            yield label.format("ECB"), lambda b, k=key, f=function: f(b, k, "ecb", b"")
            yield label.format("CBC (IV prefixed)"), lambda b, k=key, f=function, n=block: f(b[n:], k, "cbc", b[:n])
            yield label.format("CBC (HMAC + IV prefixed)"), lambda b, k=key, f=function, n=block: f(b[32 + n:], k, "cbc", b[32:32 + n])


def _xor(blob: bytes, key: bytes) -> bytes:
    return bytes(value ^ key[i % len(key)] for i, value in enumerate(blob))


def _byte_transforms(traits: Traits, extra_texts: Iterable[str]) -> Iterator[Transform]:
    """XOR and RC4, only when the IL has the XOR. More specific forms first."""
    if "xor" not in traits.opcodes:
        return
    material = _key_material(traits, extra_texts)
    keys = [item for item in material if len(item[1]) >= 2]
    if 256 in traits.ints:
        for how, key in keys:
            yield "RC4 key: " + how, lambda b, k=key: deob.rc4_crypt(b, k)
    for how, key in keys:
        yield "XOR repeating key: " + how, lambda b, k=key: _xor(b, k)
    constants = [value & 0xFF for value in traits.ints if value & 0xFF]
    for value in list(dict.fromkeys(constants))[:24]:
        yield "XOR 0x{0:02X}".format(value), lambda b, v=value: bytes(x ^ v for x in b)
        yield "XOR index ^ 0x{0:02X}".format(value), lambda b, v=value: bytes(x ^ v ^ (i & 0xFF) for i, x in enumerate(b))
        yield "XOR index + 0x{0:02X}".format(value), lambda b, v=value: bytes(x ^ ((i + v) & 0xFF) for i, x in enumerate(b))


def _wide_xor(text: str, traits: Traits, args: Sequence[Any]) -> Iterator[Tuple[str, str]]:
    """``(char)(c ^ key)`` over a string literal: keys are 16-bit, so this works on code units."""
    if "xor" not in traits.opcodes:
        return
    units = [ord(char) for char in text if ord(char) < 0x10000]
    keys = [value for value in args if isinstance(value, int)] + traits.ints
    for value in list(dict.fromkeys(item & 0xFFFF for item in keys))[:32]:
        for name, plain in (("XOR 0x{0:X}", [u ^ value for u in units]),
                            ("XOR index + 0x{0:X}", [u ^ ((i + value) & 0xFFFF) for i, u in enumerate(units)]),
                            ("XOR index ^ 0x{0:X}", [u ^ value ^ i for i, u in enumerate(units)])):
            if value or "index" in name:
                yield name.format(value), "".join(map(chr, plain))
    for secret in [item for item in args if isinstance(item, str) and item != text] + traits.texts:
        if 1 <= len(secret) <= 256:
            yield "XOR repeating key: literal", "".join(chr(u ^ ord(secret[i % len(secret)])) for i, u in enumerate(units))


def _printable(text: str) -> bool:
    return bool(text) and all(char.isprintable() or char in "\r\n\t" for char in text)


# -- decoders by family ---------------------------------------------------------------------------------------

def _decode_method(module: il.Module, method: il.Method, sites: List[Site], deadline: float) -> List[Decoded]:
    traits = _traits(module, method)
    text_at = next((i for i, kind in enumerate(method.params) if kind == "string"), None)
    if text_at is None:
        return []
    inputs: List[Tuple[Site, str]] = [(site, site.args[text_at]) for site in sites if isinstance(site.args[text_at], str) and site.args[text_at]]
    if not inputs:
        return []
    callers = {site.method for site in sites}
    owners = {name.rsplit("::", 1)[0] for name in callers}
    nearby = [value for item in module.methods.values() if item.owner in owners and item.name in (".cctor", ".ctor")
              for value in (op.value for op in item.ops if op.name == "ldstr") if value and len(value) <= 256][:16]
    nearby += [arg for site in sites[:20] for i, arg in enumerate(site.args) if i != text_at and isinstance(arg, str)][:8]

    def emit(label: str, values: List[Optional[str]]) -> List[Decoded]:
        return [Decoded(value, label, method.full, site.method, site.offset, text)
                for (site, text), value in zip(inputs, values) if value is not None and value != text]

    def accept(values: List[Optional[str]]) -> bool:
        good = [value for value in values if value]
        return len(good) * 10 >= len(values) * 8 and _convincing(good)

    forms: List[Tuple[str, List[Optional[bytes]]]] = []
    reverse = traits.has(r"Array::Reverse|Strings::StrReverse|Enumerable::Reverse")
    encoders: List[Tuple[str, Callable[[str], Optional[bytes]]]] = []
    if traits.has(r"Convert::FromBase64String"):
        encoders.append(("Base64", _b64))
        if reverse:
            encoders.append(("reversed Base64", lambda text: _b64(text[::-1])))
    if traits.has(r"Convert::(ToByte|ToInt32|FromHexString)|Byte::Parse"):
        encoders.append(("hex", _hex))
    for label, function in encoders:
        blobs = [function(text) for _site, text in inputs]
        if sum(blob is not None for blob in blobs) * 10 >= len(blobs) * 8:
            forms.append((label, blobs))

    def try_forms(transforms: Iterable[Transform], suffix: str = "") -> List[Decoded]:
        transforms = list(transforms)
        for form, blobs in forms:
            # smallest non-empty input decides quickly whether a key can be right
            probe = min((blob for blob in blobs if blob), key=len, default=b"")
            for label, function in transforms:
                if time.monotonic() > deadline:
                    return []
                first = function(probe)
                if first is None or _text(first) is None:
                    continue
                values = [_text(function(blob) or b"") if blob else None for blob in blobs]
                if accept(values):
                    return emit("{0} + {1}{2}".format(form, label, suffix), values)
        return []

    if forms:
        found = try_forms(_cipher_transforms(traits, nearby)) or try_forms(_byte_transforms(traits, nearby))
        if found:
            return found
        if not traits.has(r"Cryptography\.") and "xor" not in traits.opcodes:
            for form, blobs in forms:
                values = [_text(blob) if blob else None for blob in blobs]
                if accept(values):
                    return emit(form, values)
                if reverse:
                    values = [_text(blob[::-1]) if blob else None for blob in blobs]
                    if accept(values):
                        return emit(form + ", reversed", values)
        return []
    raw_quality = sum(deob.text_quality(text) for _site, text in inputs) / len(inputs)
    raw_readable = _convincing([text for _site, text in inputs])
    if "xor" in {op.name for op in method.ops} and any(
            re.search(r"String::(get_Chars|ToCharArray)$|Encoding::GetBytes$", name) for name in module.calls(method)):
        # the method itself walks the characters; every site may carry its own integer key, so labels are compared, not keys
        options = [list(_wide_xor(text, traits, site.args)) for site, text in inputs]
        per_site_key = "int" in method.params
        width = min((len(item) for item in options), default=0)
        for index in range(width):
            values = [item[index][1] if _printable(item[index][1]) else None for item in options]
            if accept(values):
                quality = sum(deob.text_quality(value or "") for value in values) / len(values)
                if raw_readable and quality < raw_quality + 0.1:
                    continue      # readable text in, no better text out: not an encoded string
                label = options[0][index][0]
                if per_site_key:
                    label = re.sub(r"0x[0-9A-F]+", "key argument", label)
                return emit(label, values)
    elif reverse and not traits.has(r"Cryptography\."):
        values = [text[::-1] for _site, text in inputs]
        if accept(values) and not _convincing([text for _site, text in inputs]):
            return emit("reversed", values)
    return []


def _inline_base64(module: il.Module) -> Tuple[List[Decoded], List[Tuple[str, int, bytes]]]:
    """``Convert.FromBase64String("literal")``: text, and binary blobs (payload candidates) separately."""
    found: List[Decoded] = []
    blobs: List[Tuple[str, int, bytes]] = []
    for method in module.methods.values():
        for previous, op in zip(method.ops, method.ops[1:]):
            if op.name != "call" or not module.member(op.value).endswith("Convert::FromBase64String"):
                continue
            literal = previous.value if previous.name == "ldstr" else (
                module.static_values.get(previous.value) if previous.name == "ldsfld" else None)
            blob = _b64(literal) if isinstance(literal, str) else None
            if not blob:
                continue
            text = _text(blob)
            if text is not None and deob.looks_like_text(text):
                found.append(Decoded(text, "Base64", "", method.full, previous.offset, literal))
            elif len(blob) >= 256 and len(blobs) < 16:
                blobs.append((method.full, previous.offset, blob))
    return found, blobs


def _string_table(module: il.Module, sites: Dict[int, List[Site]]) -> List[Decoded]:
    """A static byte[] decoded once (``b[i] = b[i] ^ i ^ K``) and cut by ``get(id, offset, length)`` calls."""
    out: List[Decoded] = []
    for initialiser in module.methods.values():
        names = {op.name for op in initialiser.ops}
        if initialiser.name != ".cctor" or not {"ldelem", "xor"} <= names:
            continue
        tables = [item for item in module.arrays_in(initialiser) if len(item) >= 16]
        constants = list(dict.fromkeys(op.value & 0xFF for op in initialiser.ops if op.name == "ldc" and isinstance(op.value, int)))
        getters = [m for m in module.methods.values() if m.owner == initialiser.owner and m.returns == "string"
                   and m.params in (("int", "int", "int"), ("int", "int")) and any("GetString" in c for c in module.calls(m))]
        cuts: List[Tuple[Site, int, int]] = [(site, site.args[-2], site.args[-1]) for getter in getters for site in sites.get(getter.index, ())]
        for table in tables:
            for value in constants[:24]:
                for label, plain in (("XOR index ^ 0x{0:02X}".format(value), bytes(b ^ (i & 0xFF) ^ value for i, b in enumerate(table))),
                                     ("XOR 0x{0:02X}".format(value), bytes(b ^ value for b in table))):
                    parts = [(site, _text(plain[start:start + size])) for site, start, size in cuts
                             if isinstance(start, int) and isinstance(size, int) and 0 <= start and 0 < size and start + size <= len(plain)]
                    texts = [text for _site, text in parts if text]
                    if parts and len(texts) * 10 >= len(parts) * 9 and _convincing(texts):
                        out += [Decoded(text, "string table, " + label, initialiser.full, site.method, site.offset)
                                for site, text in parts if text]
                        break
                else:
                    continue
                break
    return out


# -- ConfuserEx constants ("normal" mode) -------------------------------------------------------------------------

_M32 = 0xFFFFFFFF


def confuser_buffer(table: bytes, seed: int) -> bytes:
    """The runtime's decryption: xorshift key block, XOR, and ciphertext-chained key update."""
    key = []
    state = seed & _M32
    for _ in range(16):
        state ^= state >> 12
        state = (state ^ (state << 25)) & _M32
        state ^= state >> 27
        key.append(state)
    words = struct.unpack("<{0}I".format(len(table) // 4), table[:len(table) // 4 * 4])
    out = bytearray()
    for start in range(0, len(words) - len(words) % 16, 16):
        plain = [word ^ k for word, k in zip(words[start:start + 16], key)]
        out += struct.pack("<16I", *plain)
        key = [k ^ word for k, word in zip(key, plain)]
    return bytes(out)


def _confuser_lzma(blob: bytes) -> Optional[bytes]:
    import lzma

    if len(blob) < 16 or blob[0] >= 225:
        return None
    dictionary = struct.unpack_from("<I", blob, 1)[0]
    if not 1 << 12 <= dictionary <= 1 << 28:
        return None
    properties = blob[0]
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dictionary, "lc": properties % 9, "lp": properties // 9 % 5, "pb": properties // 45}]
    for size_bytes in (8, 4):
        size = int.from_bytes(blob[5:5 + size_bytes], "little")
        if not 0 < size <= 32 * 1024 * 1024:
            continue
        try:
            plain = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters).decompress(blob[5 + size_bytes:], size)
        except (lzma.LZMAError, ValueError):
            continue
        if len(plain) == size:
            return plain
    return None


def _confuser(module: il.Module, deadline: float) -> List[Decoded]:
    buffers: List[Tuple[il.Method, bytes]] = []
    for method in module.methods.values():
        ints = [op.value for op in method.ops if op.name == "ldc" and isinstance(op.value, int)]
        if not {12, 25, 27, 16} <= set(ints) or "xor" not in {op.name for op in method.ops}:
            continue
        tables = [item for item in module.arrays_in(method) if len(item) >= 64 and len(item) % 64 == 0]
        for table in tables[:2]:
            for seed in [value for value in dict.fromkeys(ints) if abs(value) > 0xFFFF][:12]:
                if time.monotonic() > deadline:
                    return []
                plain = _confuser_lzma(confuser_buffer(table, seed))
                if plain is not None:
                    buffers.append((method, plain))
                    break
    if not buffers:
        return []
    out: List[Decoded] = []
    for getter in module.methods.values():
        if getter.params != ("int",) or getter.returns not in ("var", "string", "object"):
            continue
        ids: List[Tuple[int, int]] = []
        pending: Optional[int] = None
        for before, op in zip(getter.ops, getter.ops[1:]):   # id * K1 ^ K2
            if op.name == "mul" and before.name == "ldc":
                pending = before.value & _M32
            elif op.name == "xor" and before.name == "ldc" and pending is not None:
                ids.append((pending, before.value & _M32))
                pending = None
        if not ids:
            continue
        for initialiser, buffer in buffers:
            for multiplier, mask in ids[:2]:
                found: List[Decoded] = []
                for method in module.methods.values():
                    for previous, op in zip(method.ops, method.ops[1:]):
                        if op.name != "call" or previous.name != "ldc" or module.own_method(op.value) is not getter:
                            continue
                        number = ((previous.value & _M32) * multiplier & _M32) ^ mask
                        at = (number & 0x3FFFFFFF) << 2
                        if at + 4 > len(buffer):
                            continue
                        size = struct.unpack_from("<I", buffer, at)[0]
                        if not 0 < size <= len(buffer) - at - 4:
                            continue      # another constant type (number / array)
                        text = _text(buffer[at + 4:at + 4 + size])
                        if text:
                            found.append(Decoded(text, "ConfuserEx constants (normal mode)", getter.full, method.full, previous.offset))
                if _convincing([item.value for item in found]):
                    out += found
                    break
    return out


def decode_strings(data: bytes, module: Optional[il.Module] = None, time_budget: float = TIME_BUDGET) -> Dict[str, Any]:
    """``{"strings": [Decoded], "blobs": [(method, offset, bytes)], "unresolved": [...], "note": str}``. Never raises."""
    result: Dict[str, Any] = {"strings": [], "blobs": [], "unresolved": [], "note": ""}
    try:
        module = module or il.Module(data)
    except Exception as exc:
        result["note"] = "IL not readable: {0}".format(str(exc)[:160])
        return result
    deadline = time.monotonic() + time_budget
    found: List[Decoded] = []
    try:
        found, result["blobs"] = _inline_base64(module)
        sites = _call_sites(module)
        for index, used in sites.items():
            method = module.methods[index]
            if method.returns not in ("string", "object") or method.size > 8000:
                continue
            if time.monotonic() > deadline:
                result["note"] = "time budget reached; some decoders not tried"
                break
            decoded = _decode_method(module, method, used, deadline)
            found += decoded
            if not decoded and "string" in method.params and len(used) >= 3:
                traits = _traits(module, method)
                if traits.has(r"Convert::FromBase64String|Cryptography\.") or "xor" in {op.name for op in method.ops}:
                    result["unresolved"].append({"decoder": method.full, "calls": len(used), "offset": "0x{0:X}".format(method.offset)})
        found += _string_table(module, sites)
        found += _confuser(module, deadline)
    except Exception as exc:   # malformed IL: keep what was decoded
        result["note"] = "string decoding stopped: {0}: {1}".format(type(exc).__name__, str(exc)[:160])
    result["strings"] = list(dict.fromkeys(found))[:MAX_RESULTS]
    return result
