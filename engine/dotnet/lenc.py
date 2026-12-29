"""Static decryption of the "LENC" cascade container (a .NET crypter's helper library: Rabbit-128, RC2-128-CBC and
AES-256-CBC under one PBKDF2 password, authenticated by Poly1305). Nothing is executed: the password is an ``ldstr`` /
const string of the IL and the cipher code is ours (``cryptography`` plus a pure-Python Rabbit, RFC 4503).

Layout (little-endian): [4] version 1, [5] layer flags 0x0F, [8:24] salt, [24:40] AES IV, [40:48] RC2 IV,
[48:56] Rabbit IV, [56] int64 plaintext length, [64] u16 name length, [66] name, 16-byte Poly1305 tag, ciphertext.
Key material = PBKDF2-HMAC-SHA256(password, salt, 200000, 32); each subkey = HMAC-SHA256(material, "LENC/<cipher>").
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import time
from typing import Iterable, List, Optional, Sequence, Tuple

ITERATIONS = 200000
MAX_PASSWORDS = 20
HEADER = 66
_M32 = 0xFFFFFFFF
_A = (0x4D34D34D, 0xD34D34D3, 0x34D34D34, 0x4D34D34D, 0xD34D34D3, 0x34D34D34, 0x4D34D34D, 0xD34D34D3)


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M32


class _Rabbit:
    def __init__(self, key: bytes, iv: Optional[bytes] = None):
        k = [struct.unpack_from("<H", key, 2 * i)[0] for i in range(8)]
        self.x = [0] * 8
        self.c = [0] * 8
        self.carry = 0
        for j in range(8):
            if j % 2 == 0:
                self.x[j] = (k[(j + 1) % 8] << 16) | k[j]
                self.c[j] = (k[(j + 4) % 8] << 16) | k[(j + 5) % 8]
            else:
                self.x[j] = (k[(j + 5) % 8] << 16) | k[(j + 4) % 8]
                self.c[j] = (k[j] << 16) | k[(j + 1) % 8]
        for _ in range(4):
            self._next()
        for j in range(8):
            self.c[j] ^= self.x[(j + 4) % 8]
        if iv:
            i0, i2 = struct.unpack("<II", iv)
            i1 = (i0 >> 16) | (i2 & 0xFFFF0000)
            i3 = ((i2 << 16) | (i0 & 0xFFFF)) & _M32
            for j, value in enumerate((i0, i1, i2, i3, i0, i1, i2, i3)):
                self.c[j] ^= value
            for _ in range(4):
                self._next()

    def _next(self) -> None:
        c, x = self.c, self.x
        for j in range(8):
            t = c[j] + _A[j] + self.carry
            self.carry = t >> 32
            c[j] = t & _M32
        g = []
        for j in range(8):
            u = (x[j] + c[j]) & _M32
            sq = u * u
            g.append(((sq & _M32) ^ (sq >> 32)) & _M32)
        x[0] = (g[0] + _rotl(g[7], 16) + _rotl(g[6], 16)) & _M32
        x[1] = (g[1] + _rotl(g[0], 8) + g[7]) & _M32
        x[2] = (g[2] + _rotl(g[1], 16) + _rotl(g[0], 16)) & _M32
        x[3] = (g[3] + _rotl(g[2], 8) + g[1]) & _M32
        x[4] = (g[4] + _rotl(g[3], 16) + _rotl(g[2], 16)) & _M32
        x[5] = (g[5] + _rotl(g[4], 8) + g[3]) & _M32
        x[6] = (g[6] + _rotl(g[5], 16) + _rotl(g[4], 16)) & _M32
        x[7] = (g[7] + _rotl(g[6], 8) + g[5]) & _M32

    def crypt(self, data: bytes) -> bytes:
        stream = bytearray()
        while len(stream) < len(data):
            self._next()
            x = self.x
            stream += struct.pack("<IIII", x[0] ^ (x[5] >> 16) ^ ((x[3] << 16) & _M32),
                                  x[2] ^ (x[7] >> 16) ^ ((x[5] << 16) & _M32),
                                  x[4] ^ (x[1] >> 16) ^ ((x[7] << 16) & _M32),
                                  x[6] ^ (x[3] >> 16) ^ ((x[1] << 16) & _M32))
        n = len(data)
        return (int.from_bytes(data, "little") ^ int.from_bytes(bytes(stream[:n]), "little")).to_bytes(n, "little")


def is_container(blob: bytes) -> bool:
    if len(blob) < HEADER + 16 + 16 or blob[4] != 1 or blob[5] != 0x0F:
        return False
    plain, = struct.unpack_from("<q", blob, 56)
    name, = struct.unpack_from("<H", blob, 64)
    body = len(blob) - HEADER - name - 16
    return name <= 1024 and 0 < plain and body % 8 == 0 and plain < body <= plain + 32


def _cbc(algorithm, data: bytes, iv: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    decryptor = Cipher(algorithm, modes.CBC(iv)).decryptor()
    out = decryptor.update(data) + decryptor.finalize()
    pad = out[-1] if out else 0
    return out[:-pad] if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad else out


def decrypt(blob: bytes, password: bytes) -> Optional[Tuple[bytes, str]]:
    """(plaintext, embedded name) when the Poly1305 tag verifies with ``password``; ``None`` otherwise."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.ciphers import algorithms
    from cryptography.hazmat.primitives.poly1305 import Poly1305
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import RC2
    except ImportError:  # older cryptography
        RC2 = getattr(algorithms, "RC2", None)
    name_length, = struct.unpack_from("<H", blob, 64)
    tag_at = HEADER + name_length
    body_at = tag_at + 16
    material = hashlib.pbkdf2_hmac("sha256", password, blob[8:24], ITERATIONS, 32)

    def sub(label: str, size: int) -> bytes:
        return hmac.new(material, label.encode(), hashlib.sha256).digest()[:size]

    try:
        Poly1305.verify_tag(sub("LENC/POLY1305", 32), blob[:tag_at] + blob[body_at:], blob[tag_at:body_at])
    except InvalidSignature:
        return None
    if RC2 is None:
        return None
    plain = _Rabbit(sub("LENC/RABBIT-128", 16), blob[48:56]).crypt(blob[body_at:])
    plain = _cbc(RC2(sub("LENC/RC2-128", 16)), plain, blob[40:48])
    plain = _cbc(algorithms.AES(sub("LENC/AES-256", 32)), plain, blob[24:40])
    expected, = struct.unpack_from("<q", blob, 56)
    return plain[:expected], blob[HEADER:tag_at].decode("utf-8", "replace")


def candidates(strings: Iterable[str], limit: int = MAX_PASSWORDS) -> List[bytes]:
    """8-64 character string constants without whitespace, 32-character ones first (the builder's key length)."""
    found = list(dict.fromkeys(text for text in strings if 8 <= len(text) <= 64 and text.isprintable()
                               and not any(ch.isspace() for ch in text) and not text.startswith(("http", "System.", "\\"))))
    found.sort(key=lambda text: (len(text) != 32, -len(set(text))))
    return [text.encode("utf-8") for text in found[:limit]]


def open_container(blob: bytes, passwords: Sequence[bytes], deadline: float) -> Optional[Tuple[bytes, str, bytes]]:
    """(plaintext, name, password) with the first password whose tag verifies, before ``deadline`` (monotonic)."""
    for password in passwords:
        if time.monotonic() > deadline:
            return None
        hit = decrypt(blob, password)
        if hit is not None:
            return hit[0], hit[1], password
    return None
