# Writes a .Z stream the way compress 2.0 did: no block mode, so code 256 is an
# ordinary dictionary entry and there is no clear code. No current tool writes
# these, so this is a small LZW encoder; gzip, which still reads them, is the check.
import subprocess, sys

def encode(data, max_bits):
    table = {bytes([i]): i for i in range(256)}
    free, width, limit = 256, 9, 1 << max_bits
    out, group = bytearray(), []

    def flush(pad):
        bits = 0
        for index, code in enumerate(group):
            bits |= code << (index * width)
        count = 8 * width if pad else len(group) * width
        out.extend(bits.to_bytes((count + 7) // 8, 'little'))
        group.clear()

    current = b''
    for byte in data:
        longer = current + bytes([byte])
        if longer in table:
            current = longer
            continue
        group.append(table[current])
        if len(group) == 8:
            flush(False)
        if free >= (1 << width) and width < max_bits:
            if group:
                flush(True)            # compress pads the group when the width grows
            width += 1
        if free < limit:
            table[longer] = free
            free += 1
        current = bytes([byte])
    if current:
        group.append(table[current])
    if group:
        flush(False)
    return bytes([0x1f, 0x9d, max_bits]) + bytes(out)

words = b'the quick brown fox jumps over the lazy dog and runs away again '.split()
data = b' '.join(words[(i * 7 + i // 5) % len(words)] for i in range(9000)) + bytes(range(256)) * 3
# Nine bits is left out: compress and gzip both mis-read their own 9-bit streams.
for max_bits in (10, 12, 16):
    packed = encode(data, max_bits)
    check = subprocess.run(['gzip', '-dc'], input=packed, capture_output=True)
    assert check.returncode == 0 and check.stdout == data, (max_bits, check.stderr[:200])
    open(f'{sys.argv[1]}/no_block_mode_{max_bits}.Z', 'wb').write(packed)
    print(max_bits, len(packed), 'bytes; gzip decodes it to the', len(data), 'original bytes')
import zlib
print('crc32', hex(zlib.crc32(data)))
