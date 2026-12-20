#![cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]

use std::sync::OnceLock;

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::*;
#[cfg(target_arch = "x86")]
use std::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

use crate::crypto::aes::{Aes, AesDecrypt, BLOCK_SIZE};
use crate::utils::cpu;

pub(crate) const LANES: usize = 8;

pub(crate) const STRIDE: usize = LANES * BLOCK_SIZE;

const SCHEDULE: usize = 15;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
type Block = __m128i;

#[cfg(target_arch = "aarch64")]
type Block = uint8x16_t;

pub(crate) fn available() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| cpu::aes() && agrees())
}

fn agrees() -> bool {
    let mut material = [0u8; 32];
    for (index, slot) in material.iter_mut().enumerate() {
        *slot = (index as u8).wrapping_mul(23).wrapping_add(5);
    }

    [16usize, 24, 32].into_iter().all(|len| {
        let key = &material[..len];
        keystream_agrees(key) && cbc_agrees(key) && blocks_agree(key)
    })
}

fn keystream_agrees(key: &[u8]) -> bool {
    let (Some(software), Some(hardware)) = (Aes::new(key), AesNi::build(key)) else {
        return false;
    };

    let mut produced = [0u8; STRIDE];
    hardware.keystream(1, LANES, &mut produced);

    (0..LANES).all(|lane| {
        let mut expected = (1u128 + lane as u128).to_le_bytes();
        software.encrypt_block_portable(&mut expected);
        produced[lane * BLOCK_SIZE..(lane + 1) * BLOCK_SIZE] == expected
    })
}

/// One block each way through the entry points [`Aes`] and [`AesDecrypt`]
/// use, and a chain of blocks through CBC encryption.
fn blocks_agree(key: &[u8]) -> bool {
    let (Some(forward), Some(backward), Some(hardware)) = (Aes::new(key), AesDecrypt::new(key), AesNi::build(key)) else {
        return false;
    };

    let mut plain = [0u8; 3 * BLOCK_SIZE];
    for (index, slot) in plain.iter_mut().enumerate() {
        *slot = (index as u8).wrapping_mul(29).wrapping_add(3);
    }
    let iv = [0xa5u8; BLOCK_SIZE];

    let mut expected = plain;
    let mut previous = iv;
    for block in expected.chunks_exact_mut(BLOCK_SIZE) {
        let block: &mut [u8; BLOCK_SIZE] = block.try_into().expect("whole block");
        block.iter_mut().zip(previous).for_each(|(byte, mask)| *byte ^= mask);
        forward.encrypt_block_portable(block);
        previous = *block;
    }

    let mut chained = plain;
    let mut chain = iv;
    hardware.cbc_encrypt(&mut chain, &mut chained);
    if chained != expected || chain != previous {
        return false;
    }

    let first: [u8; BLOCK_SIZE] = plain[..BLOCK_SIZE].try_into().expect("whole block");
    let mut sealed = first;
    forward.encrypt_block_portable(&mut sealed);

    let mut by_hardware = first;
    let mut opened = sealed;
    // SAFETY: `agrees` runs only once `cpu::aes()` has reported the AES
    // instructions, and the keys are the schedules `Aes` and `AesDecrypt`
    // built for `rounds` rounds.
    unsafe {
        encrypt_block_impl(forward.round_key_bytes(), forward.rounds(), &mut by_hardware);
        decrypt_block_impl(backward.round_key_bytes(), forward.rounds(), &mut opened);
    }

    by_hardware == sealed && opened == first
}

fn cbc_agrees(key: &[u8]) -> bool {
    let (Some(software), Some(hardware)) = (AesDecrypt::new(key), AesNiDecrypt::build(key)) else {
        return false;
    };

    let mut cipher = [0u8; STRIDE + BLOCK_SIZE];
    for (index, slot) in cipher.iter_mut().enumerate() {
        *slot = (index as u8).wrapping_mul(61).wrapping_add(17);
    }

    let iv = [0x5au8; BLOCK_SIZE];

    let mut expected = cipher;
    let mut previous = iv;
    for block in expected.chunks_mut(BLOCK_SIZE) {
        let carry: [u8; BLOCK_SIZE] = block.try_into().expect("whole block");
        let mut plain = carry;
        software.decrypt_block_portable(&mut plain);
        for (slot, mask) in plain.iter_mut().zip(previous.iter()) {
            *slot ^= mask;
        }
        block.copy_from_slice(&plain);
        previous = carry;
    }

    let mut produced = cipher;
    let mut chain = iv;
    hardware.cbc(&mut chain, &mut produced);

    produced == expected && chain == cipher[cipher.len() - BLOCK_SIZE..]
}

pub(crate) struct AesNi {
    round_keys: Box<[Block; SCHEDULE]>,
    rounds: usize,
}

unsafe impl Send for AesNi {}
unsafe impl Sync for AesNi {}

pub(crate) struct AesNiDecrypt {
    round_keys: Box<[Block; SCHEDULE]>,
    rounds: usize,
}

unsafe impl Send for AesNiDecrypt {}
unsafe impl Sync for AesNiDecrypt {}

/// Overwrite a key schedule with zeros in a way the compiler may not leave
/// out; see [`crate::crypto::Secret`].
fn wipe_schedule(round_keys: &mut [Block; SCHEDULE]) {
    for key in round_keys.iter_mut() {
        // SAFETY: `key` is a valid, aligned, exclusive reference to a vector
        // of plain bytes, for which all zeros is a value.
        unsafe { std::ptr::write_volatile(key, std::mem::zeroed()) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl Drop for AesNi {
    fn drop(&mut self) { wipe_schedule(&mut self.round_keys); }
}

impl Drop for AesNiDecrypt {
    fn drop(&mut self) { wipe_schedule(&mut self.round_keys); }
}

impl AesNi {
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        if !available() {
            return None;
        }

        Self::build(key)
    }

    pub(crate) fn keystream(&self, counter: u128, blocks: usize, out: &mut [u8]) {
        debug_assert!(blocks <= LANES);
        debug_assert!(out.len() >= blocks * BLOCK_SIZE);

        unsafe { self.keystream_impl(counter, blocks, out) }
    }
}

/// Encrypt one block with the schedule [`Aes`] built.
///
/// For callers that have seen [`available`] return true.
pub(crate) fn encrypt_block(round_keys: &[u8; 240], rounds: usize, block: &mut [u8; BLOCK_SIZE]) {
    debug_assert!(rounds < SCHEDULE);
    // SAFETY: the caller has seen `available()` return true, so the CPU has
    // the AES instructions; `rounds + 1` sixteen-byte keys fit in 240 bytes
    // for every key size `Aes` accepts.
    unsafe { encrypt_block_impl(round_keys, rounds, block) }
}

/// Decrypt one block with the schedule [`AesDecrypt`] built, which is the
/// one the equivalent inverse cipher wants.
pub(crate) fn decrypt_block(round_keys: &[u8; 240], rounds: usize, block: &mut [u8; BLOCK_SIZE]) {
    debug_assert!(rounds < SCHEDULE);
    // SAFETY: as for `encrypt_block`.
    unsafe { decrypt_block_impl(round_keys, rounds, block) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "aes,sse2")]
unsafe fn encrypt_block_impl(round_keys: &[u8; 240], rounds: usize, block: &mut [u8; BLOCK_SIZE]) {
    // SAFETY: every load is unaligned and inside `round_keys` (index at most
    // `rounds`, which is at most 14) or `block`.
    unsafe {
        let key = |index: usize| _mm_loadu_si128(round_keys.as_ptr().add(index * BLOCK_SIZE).cast());

        let mut state = _mm_xor_si128(_mm_loadu_si128(block.as_ptr().cast()), key(0));
        for round in 1..rounds {
            state = _mm_aesenc_si128(state, key(round));
        }
        state = _mm_aesenclast_si128(state, key(rounds));
        _mm_storeu_si128(block.as_mut_ptr().cast(), state);
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "aes,sse2")]
unsafe fn decrypt_block_impl(round_keys: &[u8; 240], rounds: usize, block: &mut [u8; BLOCK_SIZE]) {
    // SAFETY: as for `encrypt_block_impl`.
    unsafe {
        let key = |index: usize| _mm_loadu_si128(round_keys.as_ptr().add(index * BLOCK_SIZE).cast());

        let mut state = _mm_xor_si128(_mm_loadu_si128(block.as_ptr().cast()), key(rounds));
        for round in (1..rounds).rev() {
            state = _mm_aesdec_si128(state, key(round));
        }
        state = _mm_aesdeclast_si128(state, key(0));
        _mm_storeu_si128(block.as_mut_ptr().cast(), state);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes,neon")]
unsafe fn encrypt_block_impl(round_keys: &[u8; 240], rounds: usize, block: &mut [u8; BLOCK_SIZE]) {
    // SAFETY: every load is inside `round_keys` (index at most `rounds`,
    // which is at most 14) or `block`.
    unsafe {
        let key = |index: usize| vld1q_u8(round_keys.as_ptr().add(index * BLOCK_SIZE));

        let mut state = vld1q_u8(block.as_ptr());
        for round in 0..rounds - 1 {
            state = vaesmcq_u8(vaeseq_u8(state, key(round)));
        }
        state = veorq_u8(vaeseq_u8(state, key(rounds - 1)), key(rounds));
        vst1q_u8(block.as_mut_ptr(), state);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes,neon")]
unsafe fn decrypt_block_impl(round_keys: &[u8; 240], rounds: usize, block: &mut [u8; BLOCK_SIZE]) {
    // SAFETY: as for `encrypt_block_impl`. The schedule is the equivalent
    // inverse one, used from its last key back to its first.
    unsafe {
        let key = |index: usize| vld1q_u8(round_keys.as_ptr().add(index * BLOCK_SIZE));

        let mut state = vld1q_u8(block.as_ptr());
        for round in (2..=rounds).rev() {
            state = vaesimcq_u8(vaesdq_u8(state, key(round)));
        }
        state = veorq_u8(vaesdq_u8(state, key(1)), key(0));
        vst1q_u8(block.as_mut_ptr(), state);
    }
}

impl AesNi {
    /// Encrypt whole blocks in CBC mode where they lie, carrying the chain
    /// value in and out through `chain`.
    pub(crate) fn cbc_encrypt(&self, chain: &mut [u8; BLOCK_SIZE], data: &mut [u8]) {
        debug_assert_eq!(data.len() % BLOCK_SIZE, 0);
        // SAFETY: an `AesNi` exists only where `build` was reached, which is
        // after `cpu::aes()` reported the AES instructions.
        unsafe { self.cbc_encrypt_impl(chain, data) }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[target_feature(enable = "aes,sse2")]
    unsafe fn cbc_encrypt_impl(&self, chain: &mut [u8; BLOCK_SIZE], data: &mut [u8]) {
        // SAFETY: every load and store is unaligned and inside `chain` or a
        // sixteen-byte chunk of `data`.
        unsafe {
            let mut previous = _mm_loadu_si128(chain.as_ptr().cast());

            for block in data.chunks_exact_mut(BLOCK_SIZE) {
                let mut state = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128(block.as_ptr().cast()), previous), self.round_keys[0]);
                for &key in &self.round_keys[1..self.rounds] {
                    state = _mm_aesenc_si128(state, key);
                }
                previous = _mm_aesenclast_si128(state, self.round_keys[self.rounds]);
                _mm_storeu_si128(block.as_mut_ptr().cast(), previous);
            }

            _mm_storeu_si128(chain.as_mut_ptr().cast(), previous);
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "aes,neon")]
    unsafe fn cbc_encrypt_impl(&self, chain: &mut [u8; BLOCK_SIZE], data: &mut [u8]) {
        // SAFETY: every load and store is inside `chain` or a sixteen-byte
        // chunk of `data`.
        unsafe {
            let mut previous = vld1q_u8(chain.as_ptr());

            for block in data.chunks_exact_mut(BLOCK_SIZE) {
                let mut state = veorq_u8(vld1q_u8(block.as_ptr()), previous);
                for &key in &self.round_keys[..self.rounds - 1] {
                    state = vaesmcq_u8(vaeseq_u8(state, key));
                }
                previous = veorq_u8(vaeseq_u8(state, self.round_keys[self.rounds - 1]), self.round_keys[self.rounds]);
                vst1q_u8(block.as_mut_ptr(), previous);
            }

            vst1q_u8(chain.as_mut_ptr(), previous);
        }
    }
}

impl AesNiDecrypt {
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        if !available() {
            return None;
        }

        Self::build(key)
    }

    pub(crate) fn cbc(&self, chain: &mut [u8; BLOCK_SIZE], data: &mut [u8]) {
        debug_assert_eq!(data.len() % BLOCK_SIZE, 0);
        unsafe { self.cbc_impl(chain, data) }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl AesNi {
    fn build(key: &[u8]) -> Option<Self> {
        let software = Aes::new(key)?;
        let rounds = software.rounds();
        let bytes = software.round_key_bytes();

        let round_keys = unsafe {
            let mut keys = Box::new([_mm_setzero_si128(); SCHEDULE]);
            for (index, slot) in keys.iter_mut().enumerate().take(rounds + 1) {
                *slot = _mm_loadu_si128(bytes.as_ptr().add(index * BLOCK_SIZE).cast());
            }
            keys
        };

        Some(AesNi { round_keys, rounds })
    }

    #[target_feature(enable = "aes,sse2")]
    unsafe fn keystream_impl(&self, counter: u128, blocks: usize, out: &mut [u8]) {
        let mut state = [_mm_setzero_si128(); LANES];

        unsafe {
            for (index, slot) in state.iter_mut().enumerate().take(blocks) {
                let value = counter.wrapping_add(index as u128).to_le_bytes();
                *slot = _mm_xor_si128(_mm_loadu_si128(value.as_ptr().cast()), self.round_keys[0]);
            }

            for &key in &self.round_keys[1..self.rounds] {
                for slot in state.iter_mut().take(blocks) {
                    *slot = _mm_aesenc_si128(*slot, key);
                }
            }

            let last = self.round_keys[self.rounds];
            for (index, slot) in state.iter_mut().enumerate().take(blocks) {
                *slot = _mm_aesenclast_si128(*slot, last);
                _mm_storeu_si128(out.as_mut_ptr().add(index * BLOCK_SIZE).cast(), *slot);
            }
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl AesNiDecrypt {
    fn build(key: &[u8]) -> Option<Self> {
        let software = Aes::new(key)?;
        let rounds = software.rounds();
        let bytes = software.round_key_bytes();

        let round_keys = unsafe {
            let mut keys = Box::new([_mm_setzero_si128(); SCHEDULE]);
            for (index, slot) in keys.iter_mut().enumerate().take(rounds + 1) {
                let key = _mm_loadu_si128(bytes.as_ptr().add(index * BLOCK_SIZE).cast());
                *slot = if index == 0 || index == rounds { key } else { _mm_aesimc_si128(key) };
            }
            keys
        };

        Some(AesNiDecrypt { round_keys, rounds })
    }

    #[target_feature(enable = "aes,sse2")]
    unsafe fn cbc_impl(&self, chain: &mut [u8; BLOCK_SIZE], data: &mut [u8]) {
        unsafe {
            let mut previous = _mm_loadu_si128(chain.as_ptr().cast());

            for group in data.chunks_mut(STRIDE) {
                let blocks = group.len() / BLOCK_SIZE;
                let mut state = [_mm_setzero_si128(); LANES];
                let mut cipher = [_mm_setzero_si128(); LANES];

                for index in 0..blocks {
                    let block = _mm_loadu_si128(group.as_ptr().add(index * BLOCK_SIZE).cast());
                    cipher[index] = block;
                    state[index] = _mm_xor_si128(block, self.round_keys[self.rounds]);
                }

                for &key in self.round_keys[1..self.rounds].iter().rev() {
                    for slot in state.iter_mut().take(blocks) {
                        *slot = _mm_aesdec_si128(*slot, key);
                    }
                }

                let first = self.round_keys[0];
                for index in 0..blocks {
                    let plain = _mm_xor_si128(_mm_aesdeclast_si128(state[index], first), previous);
                    previous = cipher[index];
                    _mm_storeu_si128(group.as_mut_ptr().add(index * BLOCK_SIZE).cast(), plain);
                }
            }

            _mm_storeu_si128(chain.as_mut_ptr().cast(), previous);
        }
    }
}

#[cfg(target_arch = "aarch64")]
impl AesNi {
    fn build(key: &[u8]) -> Option<Self> {
        let software = Aes::new(key)?;
        let rounds = software.rounds();
        let bytes = software.round_key_bytes();

        let round_keys = unsafe {
            let mut keys = Box::new([vdupq_n_u8(0); SCHEDULE]);
            for (index, slot) in keys.iter_mut().enumerate().take(rounds + 1) {
                *slot = vld1q_u8(bytes.as_ptr().add(index * BLOCK_SIZE));
            }
            keys
        };

        Some(AesNi { round_keys, rounds })
    }

    #[target_feature(enable = "aes,neon")]
    unsafe fn keystream_impl(&self, counter: u128, blocks: usize, out: &mut [u8]) {
        let mut state = [vdupq_n_u8(0); LANES];

        unsafe {
            for (index, slot) in state.iter_mut().enumerate().take(blocks) {
                let value = counter.wrapping_add(index as u128).to_le_bytes();
                *slot = vld1q_u8(value.as_ptr());
            }

            for &key in &self.round_keys[..self.rounds - 1] {
                for slot in state.iter_mut().take(blocks) {
                    *slot = vaesmcq_u8(vaeseq_u8(*slot, key));
                }
            }

            let closing = self.round_keys[self.rounds - 1];
            let last = self.round_keys[self.rounds];
            for (index, slot) in state.iter_mut().enumerate().take(blocks) {
                *slot = veorq_u8(vaeseq_u8(*slot, closing), last);
                vst1q_u8(out.as_mut_ptr().add(index * BLOCK_SIZE), *slot);
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
impl AesNiDecrypt {
    fn build(key: &[u8]) -> Option<Self> {
        let software = Aes::new(key)?;
        let rounds = software.rounds();
        let bytes = software.round_key_bytes();

        let round_keys = unsafe {
            let mut keys = Box::new([vdupq_n_u8(0); SCHEDULE]);
            keys[0] = vld1q_u8(bytes.as_ptr().add(rounds * BLOCK_SIZE));
            for (index, slot) in keys.iter_mut().enumerate().take(rounds).skip(1) {
                *slot = vaesimcq_u8(vld1q_u8(bytes.as_ptr().add((rounds - index) * BLOCK_SIZE)));
            }
            keys[rounds] = vld1q_u8(bytes.as_ptr());
            keys
        };

        Some(AesNiDecrypt { round_keys, rounds })
    }

    #[target_feature(enable = "aes,neon")]
    unsafe fn cbc_impl(&self, chain: &mut [u8; BLOCK_SIZE], data: &mut [u8]) {
        unsafe {
            let mut previous = vld1q_u8(chain.as_ptr());

            for group in data.chunks_mut(STRIDE) {
                let blocks = group.len() / BLOCK_SIZE;
                let mut state = [vdupq_n_u8(0); LANES];
                let mut cipher = [vdupq_n_u8(0); LANES];

                for index in 0..blocks {
                    let block = vld1q_u8(group.as_ptr().add(index * BLOCK_SIZE));
                    cipher[index] = block;
                    state[index] = block;
                }

                for &key in &self.round_keys[..self.rounds - 1] {
                    for slot in state.iter_mut().take(blocks) {
                        *slot = vaesimcq_u8(vaesdq_u8(*slot, key));
                    }
                }

                let closing = self.round_keys[self.rounds - 1];
                let last = self.round_keys[self.rounds];
                for index in 0..blocks {
                    let plain = veorq_u8(veorq_u8(vaesdq_u8(state[index], closing), last), previous);
                    previous = cipher[index];
                    vst1q_u8(group.as_mut_ptr().add(index * BLOCK_SIZE), plain);
                }
            }

            vst1q_u8(chain.as_mut_ptr(), previous);
        }
    }
}
