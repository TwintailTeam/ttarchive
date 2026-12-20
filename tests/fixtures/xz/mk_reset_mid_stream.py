#!/usr/bin/env python3
"""Build an .xz file whose one block holds an LZMA2 stream that resets its
dictionary partway through, at offsets that are not multiples of four.

liblzma never writes such a stream itself, but 7-Zip's threaded LZMA2 encoder
writes resets (at multiples of its block size), and so does this crate's.
Every decoder has to count its position from the reset: with pb=2 the
position's low two bits pick the probabilities, so one that keeps counting
from the start of the stream goes wrong at the first byte after a reset
that falls anywhere else.

usage: mk_reset_mid_stream.py out.xz out.raw
"""
import lzma, struct, sys, zlib

FILTERS = [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}]

def raw(data):
    packer = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=FILTERS)
    return packer.compress(data) + packer.flush()

def text(seed, length):
    words = [b"alpha", b"beta", b"gamma", b"delta", b"epsilon", b"zeta", b"eta", b"theta"]
    out = bytearray()
    while len(out) < length:
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        out += words[(seed >> 16) % len(words)] + b" "
    return bytes(out[:length])

first, second, third = text(1, 1001), text(2, 70_003), text(3, 4_098)
parts = [raw(first), raw(second), raw(third)]
for part in parts:
    assert part[0] >= 0xE0 and part[-1] == 0x00, "each part is a packed chunk that resets everything, closed by a zero"
body = parts[0][:-1] + parts[1][:-1] + parts[2]
plain = first + second + third

def crc32(data): return struct.pack("<I", zlib.crc32(data))

def multibyte(value):
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)

flags = b"\x00\x01"  # the check is a CRC32
header = b"\xfd7zXZ\x00" + flags + crc32(flags)

block_header = bytearray([0x02, 0x00, 0x21, 0x01, 0x10, 0x00, 0x00, 0x00])  # one filter: LZMA2 with 64 KiB
block_header += crc32(bytes(block_header))
padding = b"\x00" * (-len(body) % 4)
check = crc32(plain)
unpadded = len(block_header) + len(body) + len(check)

index = b"\x00" + multibyte(1) + multibyte(unpadded) + multibyte(len(plain))
index += b"\x00" * (-len(index) % 4)
index += crc32(index)

backward = struct.pack("<I", len(index) // 4 - 1)
footer = crc32(backward + flags) + backward + flags + b"YZ"

open(sys.argv[1], "wb").write(header + bytes(block_header) + body + padding + check + index + footer)
open(sys.argv[2], "wb").write(plain)
