"""Payloads stored as image pixels in .NET resources (``Bitmap.GetPixel`` / ``LockBits`` loaders). Static only.

``find_images`` locates PNG / BMP data inside a resource value. A BinaryFormatter-serialised
``System.Drawing.Bitmap`` is treated as bytes: its image array is cut out, nothing is deserialised.
``pixel_streams`` turns the pixels into the byte streams a loader would rebuild. Bounded: size, pixels, variants.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
MAX_PIXELS = 6_000_000
MAX_RAW = 24 * 1024 * 1024
MAX_IMAGES = 4


@dataclass
class Image:
    width: int
    height: int
    rgba: bytes             # 4 bytes per pixel, rows top-down
    has_alpha: bool
    offset: int             # in the resource value
    kind: str
    raw_rows: bytes = b""   # BMP pixel array exactly as stored (what LockBits / a raw copy may use)


class ImageError(ValueError):
    pass


# -- PNG ---------------------------------------------------------------------------------------------

def _unfilter(raw: bytes, stride: int, height: int, bpp: int) -> bytes:
    out = bytearray(stride * height)
    previous = bytearray(stride)
    for y in range(height):
        start = y * (stride + 1)
        kind = raw[start]
        line = bytearray(raw[start + 1:start + 1 + stride])
        if kind == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif kind == 2:
            line = bytearray([(a + b) & 0xFF for a, b in zip(line, previous)])
        elif kind == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + previous[i]) >> 1)) & 0xFF
        elif kind == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = previous[i]
                c = previous[i - bpp] if i >= bpp else 0
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 0xFF
        elif kind != 0:
            raise ImageError("bad PNG filter")
        out[y * stride:(y + 1) * stride] = line
        previous = line
    return bytes(out)


def _spread(channels: List[bytes], count: int) -> bytes:
    out = bytearray(count * 4)
    for i, channel in enumerate(channels):
        out[i::4] = channel
    return bytes(out)


def decode_png(data: bytes, offset: int = 0) -> Image:
    if data[offset:offset + 8] != PNG_MAGIC:
        raise ImageError("not a PNG")
    pos = offset + 8
    header, palette, transparency = None, b"", b""
    packed: List[bytes] = []
    while pos + 8 <= len(data):
        length, = struct.unpack_from(">I", data, pos)
        kind = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        if len(body) != length:
            raise ImageError("truncated PNG")
        pos += 12 + length
        if kind == b"IHDR":
            if length < 13:
                raise ImageError("bad IHDR")
            header = struct.unpack_from(">IIBBBBB", body, 0)
        elif kind == b"PLTE":
            palette = body
        elif kind == b"tRNS":
            transparency = body
        elif kind == b"IDAT":
            packed.append(body)
        elif kind == b"IEND":
            break
    if header is None:
        raise ImageError("no IHDR")
    width, height, depth, colour, _c, _f, interlace = header
    if depth != 8 or interlace or colour not in (0, 2, 3, 4, 6):
        raise ImageError("unsupported PNG layout (depth {0}, colour {1}, interlace {2})".format(depth, colour, interlace))
    if not width or not height or width * height > MAX_PIXELS:
        raise ImageError("PNG too large or empty")
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[colour]
    stride = width * bpp
    need = (stride + 1) * height
    if need > MAX_RAW + height:
        raise ImageError("PNG too large")
    try:
        raw = zlib.decompressobj().decompress(b"".join(packed), need)
    except zlib.error as exc:
        raise ImageError("PNG data: {0}".format(exc))
    if len(raw) < need:
        raise ImageError("short PNG data")
    pixels = _unfilter(raw, stride, height, bpp)
    count = width * height
    opaque = b"\xff" * count
    if colour == 6:
        return Image(width, height, pixels, True, offset, "PNG")
    if colour == 2:
        return Image(width, height, _spread([pixels[0::3], pixels[1::3], pixels[2::3], opaque], count), False, offset, "PNG")
    if colour == 3:
        tables = [bytes((palette[i * 3 + c] if i * 3 + c < len(palette) else 0) for i in range(256)) for c in range(3)]
        alpha = bytes((transparency[i] if i < len(transparency) else 255) for i in range(256))
        return Image(width, height, _spread([pixels.translate(t) for t in tables + [alpha]], count), bool(transparency), offset, "PNG")
    grey = pixels if colour == 0 else pixels[0::2]
    return Image(width, height, _spread([grey, grey, grey, opaque if colour == 0 else pixels[1::2]], count), colour == 4, offset, "PNG")


# -- BMP ---------------------------------------------------------------------------------------------

def decode_bmp(data: bytes, offset: int = 0) -> Image:
    try:
        if data[offset:offset + 2] != b"BM":
            raise ImageError("not a BMP")
        _size, _res, pixels_at, header_size = struct.unpack_from("<IIII", data, offset + 2)
        width, height, _planes, bits, compression = struct.unpack_from("<iiHHI", data, offset + 18)
        colours = struct.unpack_from("<I", data, offset + 46)[0]
    except struct.error:
        raise ImageError("truncated BMP")
    if not 40 <= header_size <= 256 or bits not in (8, 24, 32) or compression not in (0, 3):
        raise ImageError("unsupported BMP layout")
    rows = abs(height)
    if width <= 0 or not rows or width * rows > MAX_PIXELS:
        raise ImageError("BMP too large or empty")
    bpp = bits // 8
    stride = (width * bpp + 3) & ~3
    raw = data[offset + pixels_at:offset + pixels_at + stride * rows]
    if len(raw) != stride * rows:
        raise ImageError("short BMP data")
    order = range(rows) if height < 0 else range(rows - 1, -1, -1)
    tight = b"".join(raw[y * stride:y * stride + width * bpp] for y in order)
    count = width * rows
    opaque = b"\xff" * count
    if bits == 8:
        at = offset + 14 + header_size
        table = data[at:at + 4 * (colours or 256)]
        maps = [bytes((table[i * 4 + c] if i * 4 + c < len(table) else 0) for i in range(256)) for c in (2, 1, 0)]
        channels = [tight.translate(item) for item in maps] + [opaque]
    else:
        channels = [tight[2::bpp], tight[1::bpp], tight[0::bpp], tight[3::4] if bpp == 4 else opaque]
    return Image(width, rows, _spread(channels, count), bpp == 4, offset, "BMP", raw)


def find_images(value: bytes, limit: int = MAX_IMAGES) -> Tuple[List[Image], List[str]]:
    """Decodable PNG / BMP images in a resource value (raw or inside a serialised Bitmap), and why others failed."""
    images: List[Image] = []
    notes: List[str] = []
    window = value[:4096] if value[:1] == b"\x00" else value[:64]   # serialised header, else at the start
    for magic, decoder in ((PNG_MAGIC, decode_png), (b"BM", decode_bmp)):
        at = window.find(magic)
        while at >= 0 and len(images) < limit:
            try:
                images.append(decoder(value, at))
                break
            except ImageError as exc:
                if magic == PNG_MAGIC:
                    notes.append(str(exc))
            at = window.find(magic, at + 1)
    return images, notes


# -- pixels to bytes -----------------------------------------------------------------------------------

def _transpose(image: Image) -> bytes:
    """Column order: x outer, y inner."""
    words = memoryview(image.rgba).cast("I")
    out = bytearray(len(image.rgba))
    target = memoryview(out).cast("I")
    for x in range(image.width):
        target[x * image.height:(x + 1) * image.height] = words[x::image.width]
    return bytes(out)


_ORDERS: Dict[str, Tuple[int, ...]] = {"RGB": (0, 1, 2), "BGR": (2, 1, 0), "BGRA": (2, 1, 0, 3), "RGBA": (0, 1, 2, 3),
                                       "ARGB": (3, 0, 1, 2), "R": (0,), "G": (1,), "B": (2,), "A": (3,)}


def _select(rgba: bytes, order: Tuple[int, ...]) -> bytes:
    if order == (0, 1, 2, 3):
        return rgba
    out = bytearray(len(rgba) // 4 * len(order))
    for position, channel in enumerate(order):
        out[position::len(order)] = rgba[channel::4]
    return bytes(out)


def _aligned(stream: bytes, width: int, order: int) -> Optional[bytes]:
    """Rows padded to 4 bytes, as LockBits Format24bppRgb returns them."""
    line = width * order
    pad = -line % 4
    if not pad:
        return None
    return b"".join(stream[i:i + line] + b"\0" * pad for i in range(0, len(stream), line))


def pixel_streams(image: Image) -> Iterator[Tuple[str, bytes]]:
    """(description, bytes), the most common layouts first."""
    columns: Optional[bytes] = None
    for name in ("RGB", "BGRA", "BGR", "RGBA", "ARGB", "R", "B", "G", "A"):
        order = _ORDERS[name]
        if name == "A" and not image.has_alpha:
            continue
        for direction in ("rows", "columns"):
            if direction == "columns" and columns is None:
                columns = _transpose(image)
            yield "{0} by {1}".format(name, direction), _select(image.rgba if direction == "rows" else columns or b"", order)
    padded = _aligned(_select(image.rgba, _ORDERS["BGR"]), image.width, 3)
    if padded:
        yield "BGR by rows, 4-byte row alignment", padded
    if image.raw_rows:
        yield "raw BMP pixel array", image.raw_rows
    # loaders that skip fully transparent filler pixels
    if image.has_alpha and b"\0\0\0\0" in image.rgba:
        kept = b"".join(image.rgba[i:i + 4] for i in range(0, len(image.rgba), 4) if image.rgba[i + 3])
        if kept and len(kept) != len(image.rgba):
            yield "RGB by rows, transparent pixels skipped", _select(kept, _ORDERS["RGB"])


def strip_length(stream: bytes) -> Iterator[Tuple[str, bytes]]:
    """The stream itself, and the part a leading 32-bit length describes (when it is plausible)."""
    yield "", stream
    if len(stream) > 8:
        for endian in ("<", ">"):
            size, = struct.unpack_from(endian + "I", stream, 0)
            if 64 <= size <= len(stream) - 4:
                yield ", length prefix", stream[4:4 + size]
