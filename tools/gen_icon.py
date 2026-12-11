#!/usr/bin/env python3
"""Builds assets/app.ico from the PLUG sprite in src/retro.rs."""
import pathlib
import re
import struct
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
source = (ROOT / "src/retro.rs").read_text()
sprite = re.findall(r'"([.#]+)"', re.search(r"pub const PLUG.*?\];", source, re.S).group(0))
NIGHT, CRIMSON, GOLD = (16, 16, 24, 255), (156, 32, 48, 255), (232, 185, 35, 255)


def pixels(size):
    """RGBA rows: the plug on a dark tile with a gold edge, at integer scale."""
    cell = size // 10
    margin = (size - cell * 8) // 2
    border = max(1, size // 16)
    rows = []
    for y in range(size):
        row = []
        for x in range(size):
            colour = NIGHT
            if min(x, y, size - 1 - x, size - 1 - y) < border:
                colour = GOLD
            sx, sy = (x - margin) // cell, (y - margin) // cell
            if 0 <= sx < 8 and 0 <= sy < 8 and sprite[sy][sx] == "#":
                colour = CRIMSON
            row.append(colour)
        rows.append(row)
    return rows


def dib(size):
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    body = b"".join(bytes((b, g, r, a)) for row in reversed(pixels(size)) for r, g, b, a in row)
    mask = bytes((size + 31) // 32 * 4 * size)
    return header + body + mask


def png(size):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    raw = b"".join(b"\0" + b"".join(bytes(p) for p in row) for row in pixels(size))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


images = [(s, dib(s)) for s in (16, 24, 32, 48, 64)] + [(256, png(256))]
out = struct.pack("<HHH", 0, 1, len(images))
offset = len(out) + 16 * len(images)
for size, data in images:
    out += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
    offset += len(data)
(ROOT / "assets/app.ico").write_bytes(out + b"".join(data for _, data in images))
