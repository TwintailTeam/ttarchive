use crate::crypto::Wipe;
use crate::crypto::sha1::{self, BLOCK_LEN, DIGEST_LEN, Sha1};

/// HMAC-SHA1, holding the hash state after each of its two key pads.
///
/// The pads are a block each and the same for every message under one key,
/// so both are hashed once here and every message starts from the result.
#[derive(Clone)]
pub struct HmacSha1 {
    inner: Sha1,
    outer: Sha1,
}

impl HmacSha1 {
    pub fn new(key: &[u8]) -> Self {
        let mut padded = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            padded[..DIGEST_LEN].copy_from_slice(&crate::crypto::sha1::digest(key));
        } else {
            padded[..key.len()].copy_from_slice(key);
        }

        let mut inner_key = [0u8; BLOCK_LEN];
        let mut outer_key = [0u8; BLOCK_LEN];
        for i in 0..BLOCK_LEN {
            inner_key[i] = padded[i] ^ 0x36;
            outer_key[i] = padded[i] ^ 0x5c;
        }

        let mut inner = Sha1::new();
        inner.update(&inner_key);
        let mut outer = Sha1::new();
        outer.update(&outer_key);

        padded.wipe();
        inner_key.wipe();
        outer_key.wipe();

        HmacSha1 { inner, outer }
    }

    pub fn update(&mut self, data: &[u8]) { self.inner.update(data); }

    pub fn finish(mut self) -> [u8; DIGEST_LEN] {
        let inner = std::mem::take(&mut self.inner).finish();
        let mut outer = std::mem::take(&mut self.outer);
        outer.update(&inner);
        outer.finish()
    }
}

/// The two hash states are what the key is used through; anyone holding
/// them can compute tags under it.
impl Drop for HmacSha1 {
    fn drop(&mut self) {
        self.inner.wipe();
        self.outer.wipe();
    }
}

pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = HmacSha1::new(key);
    h.update(message);
    h.finish()
}

/// A block holding one SHA-1 digest and the padding that ends a message of
/// one key pad and that digest: a one bit, zeros, and 672 as the bit length.
fn digest_block() -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    block[DIGEST_LEN] = 0x80;
    block[BLOCK_LEN - 8..].copy_from_slice(&(8 * (BLOCK_LEN + DIGEST_LEN) as u64).to_be_bytes());
    block
}

pub fn pbkdf2_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let base = HmacSha1::new(password);
    let (mut after_inner_pad, mut after_outer_pad) = (base.inner.chaining_value(), base.outer.chaining_value());

    for (block_index, chunk) in out.chunks_mut(DIGEST_LEN).enumerate() {
        let mut mac = base.clone();
        mac.update(salt);
        mac.update(&((block_index as u32) + 1).to_be_bytes());
        let first = mac.finish();

        // Every round after the first is HMAC of one 20-byte digest. Under
        // each pad that is a single compression of a block whose padding
        // never changes, starting from the state the pad left. So a round is
        // two compressions, with nothing rebuilt but the 20 bytes.
        let mut block = digest_block();
        block[..DIGEST_LEN].copy_from_slice(&first);

        let mut accumulator = [0u32; 5];
        for (slot, word) in accumulator.iter_mut().zip(first.chunks_exact(4)) {
            *slot = u32::from_be_bytes(word.try_into().expect("four bytes"));
        }

        for _ in 1..iterations {
            let mut state = after_inner_pad;
            sha1::compress(&mut state, &block);
            for (bytes, word) in block[..DIGEST_LEN].chunks_exact_mut(4).zip(state) {
                bytes.copy_from_slice(&word.to_be_bytes());
            }

            let mut state = after_outer_pad;
            sha1::compress(&mut state, &block);
            for ((bytes, word), sum) in block[..DIGEST_LEN].chunks_exact_mut(4).zip(state).zip(accumulator.iter_mut()) {
                bytes.copy_from_slice(&word.to_be_bytes());
                *sum ^= word;
            }
        }

        let mut derived = [0u8; DIGEST_LEN];
        for (bytes, word) in derived.chunks_exact_mut(4).zip(accumulator) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        let take = chunk.len();
        chunk.copy_from_slice(&derived[..take]);

        derived.wipe();
        accumulator.wipe();
        block.wipe();
    }

    after_inner_pad.wipe();
    after_outer_pad.wipe();
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
