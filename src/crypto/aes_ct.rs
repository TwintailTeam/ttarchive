use crate::crypto::aes::BLOCK_SIZE;

pub(crate) const BATCH: usize = 4;

pub(crate) const BATCH_BYTES: usize = BATCH * BLOCK_SIZE;

type Planes = [u64; 8];

const LOW_BITS: u64 = 0x0101_0101_0101_0101;

fn pack(bytes: &[u8; BATCH_BYTES]) -> Planes {
    let mut planes = [0u64; 8];
    for (index, chunk) in bytes.chunks_exact(8).enumerate() {
        let word = u64::from_le_bytes(chunk.try_into().expect("eight bytes"));
        for (bit, plane) in planes.iter_mut().enumerate() {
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
            let byte = (plane >> (8 * index)) & 0xff;
            let dealt = byte.wrapping_mul(LOW_BITS) & 0x8040_2010_0804_0201;
            word |= (((dealt + 0x7f7f_7f7f_7f7f_7f7f) >> 7) & LOW_BITS) << bit;
        }
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

const INTO_TOWER: [u8; 8] = [0xa1, 0x04, 0xfc, 0x18, 0x70, 0xd2, 0xac, 0xa0];

const OUT_OF_TOWER_THEN_AFFINE: [u8; 8] = [0x45, 0x3f, 0x69, 0x25, 0x3b, 0xee, 0xd0, 0x06];

const AFFINE_INVERSE_THEN_INTO_TOWER: [u8; 8] = [0x62, 0x92, 0x12, 0x6f, 0xf7, 0x78, 0x71, 0xc6];

const OUT_OF_TOWER: [u8; 8] = [0x81, 0xb0, 0x02, 0xc2, 0xca, 0x54, 0x8e, 0xd4];

const SQUARE: [u8; 4] = [0x05, 0x04, 0x0a, 0x08];

const SQUARE_TIMES_LAMBDA: [u8; 4] = [0x04, 0x0e, 0x02, 0x0d];

const AFFINE_CONSTANT: u8 = 0x63;
const AFFINE_INVERSE_CONSTANT_IN_TOWER: u8 = 0x47;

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

#[inline(always)]
fn add_constant(state: &mut Planes, constant: u8) {
    for (bit, plane) in state.iter_mut().enumerate() {
        if constant >> bit & 1 == 1 {
            *plane = !*plane;
        }
    }
}

#[inline(always)]
fn multiply(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut product = [0u64; 7];
    for i in 0..4 {
        for j in 0..4 {
            product[i + j] ^= a[i] & b[j];
        }
    }
    for power in (4..7).rev() {
        let term = product[power];
        product[power - 4] ^= term;
        product[power - 3] ^= term;
    }
    [product[0], product[1], product[2], product[3]]
}

#[inline(always)]
fn add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] { [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]] }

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

const fn every_block(pattern: u16) -> u64 { (pattern as u64) * 0x0001_0001_0001_0001 }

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

#[inline(always)]
fn rows_below(plane: u64, rows: u32) -> u64 {
    let kept = every_block(0xffff) / 0xf * ((1 << (4 - rows)) - 1);
    ((plane >> rows) & kept) | ((plane << (4 - rows)) & !kept)
}

#[inline(always)]
fn double(a: &Planes) -> Planes { [a[7], a[0] ^ a[7], a[1], a[2] ^ a[7], a[3] ^ a[7], a[4], a[5], a[6]] }

#[inline(always)]
fn mix_columns(state: &mut Planes) {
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

pub(crate) fn sub_word(word: [u8; 4]) -> [u8; 4] {
    let mut bytes = [0u8; BATCH_BYTES];
    bytes[..4].copy_from_slice(&word);
    let mut planes = pack(&bytes);
    sub_bytes(&mut planes);
    let out = unpack(&planes);
    [out[0], out[1], out[2], out[3]]
}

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
