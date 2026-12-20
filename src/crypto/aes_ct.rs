//! AES for a CPU with no AES instructions, in time that does not depend on
//! the key or the data.
//!
//! The usual software AES looks its S-box up in a table, and which part of
//! the table it touches depends on a byte of key mixed with a byte of data.
//! The cache remembers, and another process on the machine can measure what
//! it remembers; keys have been recovered that way. Nothing here indexes
//! memory by a secret or branches on one.
//!
//! The state is held bit-sliced: eight words, one for each bit position of a
//! byte, each holding that bit of all sixteen bytes of four blocks at once.
//! Every step of the cipher is then a fixed sequence of ANDs, XORs and
//! shifts on those words. The S-box, which is inversion in GF(2^8) followed
//! by an affine map, is computed as such rather than looked up.
//!
//! This is a few times slower than the table version it replaced and far
//! slower than the instructions. It is what runs only where there are none.

use crate::crypto::aes::BLOCK_SIZE;

/// How many blocks one pass handles.
pub(crate) const BATCH: usize = 4;

pub(crate) const BATCH_BYTES: usize = BATCH * BLOCK_SIZE;

/// Bit `b` of every byte of a batch: bit `p` of `planes[b]` is bit `b` of
/// byte `p`.
type Planes = [u64; 8];

const LOW_BITS: u64 = 0x0101_0101_0101_0101;

fn pack(bytes: &[u8; BATCH_BYTES]) -> Planes {
    let mut planes = [0u64; 8];
    for (index, chunk) in bytes.chunks_exact(8).enumerate() {
        let word = u64::from_le_bytes(chunk.try_into().expect("eight bytes"));
        for (bit, plane) in planes.iter_mut().enumerate() {
            // One bit from each of eight bytes, gathered into the top byte.
            let gathered = ((word >> bit) & LOW_BITS).wrapping_mul(0x0102_0408_1020_4080) >> 56;
            *plane |= gathered << (8 * index);
        }
    }
    planes
}

fn unpack(planes: &Planes) -> [u8; BATCH_BYTES] {
    let mut bytes = [0u8; BATCH_BYTES];
    for (index, chunk) in bytes.chunks_exact_mut(8).enumerate() {
        let mut word = 0u64;
        for (bit, plane) in planes.iter().enumerate() {
            // Eight bits of one byte, dealt out to the low bit of eight.
            let byte = (plane >> (8 * index)) & 0xff;
            let dealt = byte.wrapping_mul(LOW_BITS) & 0x8040_2010_0804_0201;
            word |= (((dealt + 0x7f7f_7f7f_7f7f_7f7f) >> 7) & LOW_BITS) << bit;
        }
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

// The S-box is inversion in GF(2^8) followed by an affine map. Inverting
// there directly takes four multiplications of 64 ANDs each. GF(2^8) is also
// GF(16) extended by a root of y^2 + y + 8, and in that form an element is a
// pair of nibbles whose inverse takes five multiplications in GF(16), of 16
// ANDs each. Getting from one form to the other is a linear map, an 8-by-8
// matrix of bits, and so is the affine map, which is folded into the way
// back. The matrices below are derived, and the whole inversion checked for
// all 256 bytes, by tests/fixtures/aes/derive_tower.py; the tests check the
// cipher built on them against published vectors and an independent
// implementation.
//
// Each row is the set of input bits that are XORed to make one output bit.

/// The AES field into the tower.
const INTO_TOWER: [u8; 8] = [0xa1, 0x04, 0xfc, 0x18, 0x70, 0xd2, 0xac, 0xa0];

/// The tower back into the AES field, then the linear part of the S-box's
/// affine map.
const OUT_OF_TOWER_THEN_AFFINE: [u8; 8] = [0x45, 0x3f, 0x69, 0x25, 0x3b, 0xee, 0xd0, 0x06];

/// The linear part of the inverse affine map, then into the tower.
const AFFINE_INVERSE_THEN_INTO_TOWER: [u8; 8] = [0x62, 0x92, 0x12, 0x6f, 0xf7, 0x78, 0x71, 0xc6];

/// The tower back into the AES field.
const OUT_OF_TOWER: [u8; 8] = [0x81, 0xb0, 0x02, 0xc2, 0xca, 0x54, 0x8e, 0xd4];

/// Squaring in GF(16) = GF(2)[z]/(z^4 + z + 1).
const SQUARE: [u8; 4] = [0x05, 0x04, 0x0a, 0x08];

/// Squaring in GF(16), then multiplying by 8, the constant of the tower's
/// polynomial.
const SQUARE_TIMES_LAMBDA: [u8; 4] = [0x04, 0x0e, 0x02, 0x0d];

/// The S-box's affine constant, and the inverse map's constant 0x05 carried
/// into the tower.
const AFFINE_CONSTANT: u8 = 0x63;
const AFFINE_INVERSE_CONSTANT_IN_TOWER: u8 = 0x47;

/// Apply a matrix of bits. The branches follow the matrix, which is a
/// constant, and vanish when this is compiled.
#[inline(always)]
fn linear<const N: usize>(rows: &[u8; N], input: &[u64; N]) -> [u64; N] {
    let mut out = [0u64; N];
    for (bit, row) in rows.iter().enumerate() {
        for (source, plane) in input.iter().enumerate() {
            if row >> source & 1 == 1 {
                out[bit] ^= plane;
            }
        }
    }
    out
}

/// Add a constant to every byte: flip the planes its set bits name.
#[inline(always)]
fn add_constant(state: &mut Planes, constant: u8) {
    for (bit, plane) in state.iter_mut().enumerate() {
        if constant >> bit & 1 == 1 {
            *plane = !*plane;
        }
    }
}

/// Multiply in GF(16), every nibble position at once.
#[inline(always)]
fn multiply(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut product = [0u64; 7];
    for i in 0..4 {
        for j in 0..4 {
            product[i + j] ^= a[i] & b[j];
        }
    }
    // z^4 = z + 1
    for power in (4..7).rev() {
        let term = product[power];
        product[power - 4] ^= term;
        product[power - 3] ^= term;
    }
    [product[0], product[1], product[2], product[3]]
}

#[inline(always)]
fn add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] { [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]] }

/// The inverse of every byte, in the tower form, with zero left as zero.
///
/// For a byte `h y + l`, the product with its conjugate is in GF(16):
/// `d = 8 h^2 + h l + l^2`. The inverse is then `(h / d) y + (h + l) / d`,
/// and `1 / d` is `d^14`, three squarings and two multiplications.
#[inline(always)]
fn invert(byte: &Planes) -> Planes {
    let low = [byte[0], byte[1], byte[2], byte[3]];
    let high = [byte[4], byte[5], byte[6], byte[7]];

    let norm = add(&add(&linear(&SQUARE_TIMES_LAMBDA, &high), &multiply(&high, &low)), &linear(&SQUARE, &low));
    let norm2 = linear(&SQUARE, &norm);
    let norm4 = linear(&SQUARE, &norm2);
    let norm8 = linear(&SQUARE, &norm4);
    let over_norm = multiply(&multiply(&norm2, &norm4), &norm8);

    let new_high = multiply(&high, &over_norm);
    let new_low = multiply(&add(&high, &low), &over_norm);
    [new_low[0], new_low[1], new_low[2], new_low[3], new_high[0], new_high[1], new_high[2], new_high[3]]
}

#[inline(always)]
fn sub_bytes(state: &mut Planes) {
    let inverse = invert(&linear(&INTO_TOWER, state));
    *state = linear(&OUT_OF_TOWER_THEN_AFFINE, &inverse);
    add_constant(state, AFFINE_CONSTANT);
}

#[inline(always)]
fn inv_sub_bytes(state: &mut Planes) {
    let mut unmapped = linear(&AFFINE_INVERSE_THEN_INTO_TOWER, state);
    add_constant(&mut unmapped, AFFINE_INVERSE_CONSTANT_IN_TOWER);
    *state = linear(&OUT_OF_TOWER, &invert(&unmapped));
}

/// A sixteen-bit pattern repeated for each block of the batch.
const fn every_block(pattern: u16) -> u64 { (pattern as u64) * 0x0001_0001_0001_0001 }

// Within a block, byte `row + 4 * column` is bit `row + 4 * column` of its
// sixteen: a row is every fourth bit, and moving a byte along its row by one
// column moves its bit by four places.

#[inline(always)]
fn shift_rows(state: &mut Planes) {
    for plane in state.iter_mut() {
        let p = *plane;
        *plane = (p & every_block(0x1111)) | ((p & every_block(0x2220)) >> 4) | ((p & every_block(0x0002)) << 12) | ((p & every_block(0x4400)) >> 8) | ((p & every_block(0x0044)) << 8) | ((p & every_block(0x8000)) >> 12) | ((p & every_block(0x0888)) << 4);
    }
}

#[inline(always)]
fn inv_shift_rows(state: &mut Planes) {
    for plane in state.iter_mut() {
        let p = *plane;
        *plane = (p & every_block(0x1111)) | ((p & every_block(0x0222)) << 4) | ((p & every_block(0x2000)) >> 12) | ((p & every_block(0x0044)) << 8) | ((p & every_block(0x4400)) >> 8) | ((p & every_block(0x0008)) << 12) | ((p & every_block(0x8880)) >> 4);
    }
}

/// Every byte replaced by the one `rows` below it in its column, wrapping.
#[inline(always)]
fn rows_below(plane: u64, rows: u32) -> u64 {
    let kept = every_block(0xffff) / 0xf * ((1 << (4 - rows)) - 1);
    ((plane >> rows) & kept) | ((plane << (4 - rows)) & !kept)
}

/// Every byte doubled in the field.
#[inline(always)]
fn double(a: &Planes) -> Planes { [a[7], a[0] ^ a[7], a[1], a[2] ^ a[7], a[3] ^ a[7], a[4], a[5], a[6]] }

#[inline(always)]
fn mix_columns(state: &mut Planes) {
    // Each byte becomes 2a + 3b + c + d, where b, c and d are the bytes
    // below it: 2(a + b) + b + c + d.
    let mut sum = [0u64; 8];
    let mut rest = [0u64; 8];
    for bit in 0..8 {
        let below = rows_below(state[bit], 1);
        sum[bit] = state[bit] ^ below;
        rest[bit] = below ^ rows_below(state[bit], 2) ^ rows_below(state[bit], 3);
    }
    let doubled = double(&sum);
    for bit in 0..8 {
        state[bit] = doubled[bit] ^ rest[bit];
    }
}

#[inline(always)]
fn inv_mix_columns(state: &mut Planes) {
    // The inverse is the forward step after adding 4(a + c) to each byte,
    // c being the byte two below.
    let mut pair = [0u64; 8];
    for bit in 0..8 {
        pair[bit] = state[bit] ^ rows_below(state[bit], 2);
    }
    let fourfold = double(&double(&pair));
    for bit in 0..8 {
        state[bit] ^= fourfold[bit];
    }
    mix_columns(state);
}

#[inline(always)]
fn add_round_key(state: &mut Planes, key: &Planes) {
    for bit in 0..8 {
        state[bit] ^= key[bit];
    }
}

/// The S-box applied to four bytes, for the key schedule.
pub(crate) fn sub_word(word: [u8; 4]) -> [u8; 4] {
    let mut bytes = [0u8; BATCH_BYTES];
    bytes[..4].copy_from_slice(&word);
    let mut planes = pack(&bytes);
    sub_bytes(&mut planes);
    let out = unpack(&planes);
    [out[0], out[1], out[2], out[3]]
}

/// A key schedule laid out for the bit-sliced rounds: each round key as
/// planes, repeated for every block of a batch.
#[derive(Clone)]
pub(crate) struct Schedule {
    keys: [Planes; 15],
    rounds: usize,
}

impl Drop for Schedule {
    fn drop(&mut self) {
        for key in self.keys.iter_mut() {
            crate::crypto::Wipe::wipe(key);
        }
    }
}

impl Schedule {
    /// The schedule for `round_keys`, built in the allocation it is returned
    /// in, so that no copy of it is left on the way there.
    pub(crate) fn boxed(round_keys: &[u8; 240], rounds: usize) -> Box<Self> {
        let mut schedule = Box::new(Schedule { keys: [[0u64; 8]; 15], rounds });
        for (round, key) in schedule.keys.iter_mut().enumerate().take(rounds + 1) {
            let mut bytes = [0u8; BATCH_BYTES];
            for block in bytes.chunks_exact_mut(BLOCK_SIZE) {
                block.copy_from_slice(&round_keys[round * BLOCK_SIZE..(round + 1) * BLOCK_SIZE]);
            }
            *key = pack(&bytes);
            crate::crypto::Wipe::wipe(&mut bytes);
        }
        schedule
    }

    /// Encrypt four blocks where they lie.
    pub(crate) fn encrypt(&self, blocks: &mut [u8; BATCH_BYTES]) {
        let mut state = pack(blocks);

        add_round_key(&mut state, &self.keys[0]);
        for key in &self.keys[1..self.rounds] {
            sub_bytes(&mut state);
            shift_rows(&mut state);
            mix_columns(&mut state);
            add_round_key(&mut state, key);
        }
        sub_bytes(&mut state);
        shift_rows(&mut state);
        add_round_key(&mut state, &self.keys[self.rounds]);

        *blocks = unpack(&state);
    }

    /// Decrypt four blocks where they lie.
    pub(crate) fn decrypt(&self, blocks: &mut [u8; BATCH_BYTES]) {
        let mut state = pack(blocks);

        add_round_key(&mut state, &self.keys[self.rounds]);
        for key in self.keys[1..self.rounds].iter().rev() {
            inv_shift_rows(&mut state);
            inv_sub_bytes(&mut state);
            add_round_key(&mut state, key);
            inv_mix_columns(&mut state);
        }
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state);
        add_round_key(&mut state, &self.keys[0]);

        *blocks = unpack(&state);
    }
}
