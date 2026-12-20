# Derives the linear maps that carry the AES field GF(2^8) = GF(2)[x]/(x^8+x^4+x^3+x+1)
# into the tower GF((2^4)^2), where inversion costs five multiplications in GF(16),
# and back. Prints them as Rust constants: row i is the mask of input bits that are
# XORed together to make output bit i.
import itertools, random

def g16mul(a, b):
    p = 0
    for i in range(4):
        if (b >> i) & 1: p ^= a << i
    for i in (6, 5, 4):
        if (p >> i) & 1: p ^= (0b10011 << (i - 4))      # z^4 = z + 1
    return p

# y^2 + y + lam is irreducible over GF(16) when lam is not t^2 + t for any t
lam = next(l for l in range(1, 16) if all(g16mul(t, t) ^ t != l for t in range(16)))

def tmul(a, b):
    a1, a0, b1, b0 = a >> 4, a & 15, b >> 4, b & 15
    hh = g16mul(a1, b1)
    return ((hh ^ g16mul(a1, b0) ^ g16mul(a0, b1)) << 4) | (g16mul(hh, lam) ^ g16mul(a0, b0))

def tpow(a, n):
    r = 1
    for _ in range(n): r = tmul(r, a)
    return r

def amul(a, b):
    p = 0
    for i in range(8):
        if (b >> i) & 1: p ^= a << i
    for i in range(14, 7, -1):
        if (p >> i) & 1: p ^= 0x11b << (i - 8)
    return p

# a root of the AES polynomial in the tower field
beta = next(b for b in range(2, 256) if tpow(b, 8) ^ tpow(b, 4) ^ tpow(b, 3) ^ b ^ 1 == 0)
powers = [tpow(beta, i) for i in range(8)]
def to_tower(x):
    r = 0
    for i in range(8):
        if (x >> i) & 1: r ^= powers[i]
    return r
table = [to_tower(x) for x in range(256)]
assert sorted(table) == list(range(256))
back = [0] * 256
for x, t in enumerate(table): back[t] = x
rng = random.Random(1)
for _ in range(2000):
    a, b = rng.randrange(256), rng.randrange(256)
    assert to_tower(amul(a, b)) == tmul(to_tower(a), to_tower(b))

def rows(f):
    """matrix of a GF(2)-linear map on 8 bits (or 4), as row masks"""
    width = 8
    cols = [f(1 << j) for j in range(width)]
    return [sum(((cols[j] >> i) & 1) << j for j in range(width)) for i in range(width)]

def affine(x):      # the linear part of the S-box's affine map
    r = 0
    for i in range(8):
        bit = ((x >> i) ^ (x >> ((i + 4) % 8)) ^ (x >> ((i + 5) % 8)) ^ (x >> ((i + 6) % 8)) ^ (x >> ((i + 7) % 8))) & 1
        r |= bit << i
    return r
def inv_affine(x):  # the linear part of its inverse
    r = 0
    for i in range(8):
        bit = ((x >> ((i + 2) % 8)) ^ (x >> ((i + 5) % 8)) ^ (x >> ((i + 7) % 8))) & 1
        r |= bit << i
    return r
for x in range(256): assert inv_affine(affine(x)) == x

def fmt(name, masks, doc):
    print(f'/// {doc}')
    print(f'const {name}: [u8; {len(masks)}] = [' + ', '.join(f'0x{m:02x}' for m in masks) + '];')

print(f'// lambda = {lam}, beta = 0x{beta:02x}')
fmt('INTO_TOWER', rows(lambda x: table[x]), 'The AES field into the tower.')
fmt('OUT_OF_TOWER_THEN_AFFINE', rows(lambda t: affine(back[t])), 'The tower back into the AES field, then the linear part of the S-box\'s affine map.')
fmt('AFFINE_INVERSE_THEN_INTO_TOWER', rows(lambda x: table[inv_affine(x)]), 'The linear part of the inverse affine map, then into the tower.')
fmt('OUT_OF_TOWER', rows(lambda t: back[t]), 'The tower back into the AES field.')
r4 = lambda f: [m & 15 for m in rows(lambda x: f(x & 15))[:4]]
fmt('SQUARE', r4(lambda a: g16mul(a, a)), 'Squaring in GF(16).')
fmt('SQUARE_TIMES_LAMBDA', r4(lambda a: g16mul(g16mul(a, a), lam)), 'Squaring in GF(16), then multiplying by the constant of the tower\'s polynomial.')
# the inverse-affine constant 0x05 has to be added before the map into the tower: its image
print(f'// inverse affine constant 0x05 maps into the tower as 0x{table[0x05]:02x}; affine(0) constant stays 0x63')

# a reference: the tower inversion, checked against the field
def tinv(t):
    a1, a0 = t >> 4, t & 15
    d = g16mul(g16mul(a1, a1), lam) ^ g16mul(a1, a0) ^ g16mul(a0, a0)
    d2 = g16mul(d, d); d4 = g16mul(d2, d2); d8 = g16mul(d4, d4)
    di = g16mul(g16mul(d2, d4), d8)
    return (g16mul(a1, di) << 4) | g16mul(a0 ^ a1, di)
for x in range(1, 256):
    inv = back[tinv(table[x])]
    assert amul(x, inv) == 1, x
assert tinv(0) == 0
print('// checked: the tower inversion is the field inversion for all 256 bytes')
