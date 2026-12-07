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
        keystream_agrees(key) && cbc_agrees(key)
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
        software.encrypt_block(&mut expected);
        produced[lane * BLOCK_SIZE..(lane + 1) * BLOCK_SIZE] == expected
    })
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
        software.decrypt_block(&mut plain);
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
    round_keys: [Block; SCHEDULE],
    rounds: usize,
}

unsafe impl Send for AesNi {}
unsafe impl Sync for AesNi {}

pub(crate) struct AesNiDecrypt {
    round_keys: [Block; SCHEDULE],
    rounds: usize,
}

unsafe impl Send for AesNiDecrypt {}
unsafe impl Sync for AesNiDecrypt {}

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
            let mut keys = [_mm_setzero_si128(); SCHEDULE];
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
            let mut keys = [_mm_setzero_si128(); SCHEDULE];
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
            let mut keys = [vdupq_n_u8(0); SCHEDULE];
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
            let mut keys = [vdupq_n_u8(0); SCHEDULE];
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
