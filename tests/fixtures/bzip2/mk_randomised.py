# Builds a bzip2 stream whose one block has the "randomised" bit set, as bzip2 0.9.0
# wrote for blocks that sorted slowly. Verified against the reference tool.
import bz2, ctypes, ctypes.util, random, subprocess, sys

lib = ctypes.CDLL(ctypes.util.find_library('bz2'))
gaps = list((ctypes.c_int32 * 512).in_dll(lib, 'BZ2_rNums'))

def crc_bzip2(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc ^ 0xFFFFFFFF

def no_runs(data): return all(not (data[i] == data[i+1] == data[i+2] == data[i+3]) for i in range(len(data) - 3))

rng = random.Random(7)
words = [b'alpha', b'beta', b'gamma', b'delta', b'epsilon', b'zeta', b'eta', b'theta']
data = b' '.join(rng.choice(words) for _ in range(6000))
assert no_runs(data)            # so run-length coding leaves it as it is

masked = bytearray(data)
at, index = 0, 0
while True:
    at += gaps[index % 512]; index += 1
    if at - 2 >= len(masked): break
    masked[at - 2] ^= 1
assert no_runs(masked) and masked != data

packed = bytearray(bz2.compress(bytes(masked), 9))
assert packed[4:10] == bytes.fromhex('314159265359')
crc = crc_bzip2(data)
packed[10:14] = crc.to_bytes(4, 'big')
packed[14] |= 0x80              # the randomised bit follows the block checksum

bits = ''.join(f'{b:08b}' for b in packed)
footer = bits.rindex(f'{0x177245385090:048b}')
bits = bits[:footer + 48] + f'{crc:032b}' + bits[footer + 80:]
packed = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))

out = sys.argv[1]
open(out + '.bz2', 'wb').write(packed)
open(out + '.expected', 'wb').write(data)
check = subprocess.run(['bzip2', '-dc', out + '.bz2'], capture_output=True)
assert check.returncode == 0 and check.stdout == data, check.stderr
print('ok', len(packed), 'bytes; reference bzip2 decodes it to the', len(data), 'original bytes')
