#![cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]

use std::sync::OnceLock;

use crate::crypto::{sha1, sha256, sha512};

pub fn sha256_available() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| crate::utils::cpu::sha2() && sha256_agrees())
}

pub fn sha1_available() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| crate::utils::cpu::sha2() && sha1_agrees())
}

pub fn sha512_available() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| crate::utils::cpu::sha512() && sha512_agrees())
}

fn shapes<const N: usize>() -> [[u8; N]; 4] {
    let mut counted = [0u8; N];
    for (index, slot) in counted.iter_mut().enumerate() {
        *slot = (index as u8).wrapping_mul(31).wrapping_add(7);
    }

    let mut padded = [0u8; N];
    padded[0] = b'a';
    padded[1] = 0x80;
    padded[N - 1] = 8;

    [[0u8; N], [0xffu8; N], counted, padded]
}

fn sha256_agrees() -> bool {
    let start = [0x6a09_e667u32, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];

    shapes::<64>().into_iter().all(|block| {
        let mut hardware = start;
        sha256_block(&mut hardware, &block);

        let mut software = start;
        sha256::software_block(&mut software, &block);

        hardware == software
    })
}

fn sha1_agrees() -> bool {
    let start = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0];

    shapes::<64>().into_iter().all(|block| {
        let mut hardware = start;
        sha1_block(&mut hardware, &block);

        let mut software = start;
        sha1::software_block(&mut software, &block);

        hardware == software
    })
}

fn sha512_agrees() -> bool {
    let start = [0x6a09_e667_f3bc_c908u64, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1, 0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f, 0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179];

    shapes::<128>().into_iter().all(|block| {
        let mut hardware = start;
        sha512_block(&mut hardware, &block);

        let mut software = start;
        sha512::software_block(&mut software, &block);

        hardware == software
    })
}

pub(crate) fn sha512_block(state: &mut [u64; 8], block: &[u8; 128]) {
    let w = sha512::schedule(block);
    unsafe { sha512_rounds(state, &w) };
}

pub(crate) fn sha256_block(state: &mut [u32; 8], block: &[u8; 64]) { sha256_blocks(state, block) }

pub(crate) fn sha1_block(state: &mut [u32; 5], block: &[u8; 64]) { sha1_blocks(state, block) }

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) fn sha256_blocks(state: &mut [u32; 8], data: &[u8]) { unsafe { sha256_rounds(state, data) } }

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) fn sha1_blocks(state: &mut [u32; 5], data: &[u8]) { unsafe { sha1_rounds(state, data) } }

#[cfg(target_arch = "aarch64")]
pub(crate) fn sha256_blocks(state: &mut [u32; 8], data: &[u8]) { unsafe { sha256_rounds(state, data) } }

#[cfg(target_arch = "aarch64")]
pub(crate) fn sha1_blocks(state: &mut [u32; 5], data: &[u8]) { unsafe { sha1_rounds(state, data) } }

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
unsafe fn sha256_rounds(state: &mut [u32; 8], data: &[u8]) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    unsafe {
        let k = sha256::constants();
        let big_endian = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);

        let abcd = _mm_loadu_si128(state.as_ptr() as *const __m128i);
        let efgh = _mm_loadu_si128(state.as_ptr().add(4) as *const __m128i);

        let shuffled = _mm_shuffle_epi32(abcd, 0xb1);
        let reversed = _mm_shuffle_epi32(efgh, 0x1b);
        let mut abef = _mm_alignr_epi8(shuffled, reversed, 8);
        let mut cdgh = _mm_blend_epi16(reversed, shuffled, 0xf0);

        for block in data.chunks_exact(64) {
            let kept_abef = abef;
            let kept_cdgh = cdgh;

            let mut w = [_mm_setzero_si128(); 4];
            for (index, slot) in w.iter_mut().enumerate() {
                *slot = _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().add(index * 16) as *const __m128i), big_endian);
            }

            macro_rules! quartet {
                ($quartet:literal $(, $step:ident)*) => {{
                    const NOW: usize = $quartet % 4;
                    let packed = _mm_add_epi32(w[NOW], _mm_loadu_si128(k.as_ptr().add($quartet * 4) as *const __m128i));
                    cdgh = _mm_sha256rnds2_epu32(cdgh, abef, packed);
                    abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32(packed, 0x0e));
                    $(quartet!(@$step $quartet);)*
                }};
                (@extend $quartet:literal) => {{
                    let middle = _mm_alignr_epi8(w[$quartet % 4], w[($quartet + 3) % 4], 4);
                    w[($quartet + 1) % 4] = _mm_sha256msg2_epu32(_mm_add_epi32(w[($quartet + 1) % 4], middle), w[$quartet % 4]);
                }};
                (@fold $quartet:literal) => {{
                    w[($quartet + 3) % 4] = _mm_sha256msg1_epu32(w[($quartet + 3) % 4], w[$quartet % 4]);
                }};
            }
            quartet!(0);
            quartet!(1, fold);
            quartet!(2, fold);
            quartet!(3, extend, fold);
            quartet!(4, extend, fold);
            quartet!(5, extend, fold);
            quartet!(6, extend, fold);
            quartet!(7, extend, fold);
            quartet!(8, extend, fold);
            quartet!(9, extend, fold);
            quartet!(10, extend, fold);
            quartet!(11, extend, fold);
            quartet!(12, extend, fold);
            quartet!(13, extend);
            quartet!(14, extend);
            quartet!(15);

            abef = _mm_add_epi32(abef, kept_abef);
            cdgh = _mm_add_epi32(cdgh, kept_cdgh);
        }

        let folded = _mm_shuffle_epi32(abef, 0x1b);
        let other = _mm_shuffle_epi32(cdgh, 0xb1);

        _mm_storeu_si128(state.as_mut_ptr() as *mut __m128i, _mm_blend_epi16(folded, other, 0xf0));
        _mm_storeu_si128(state.as_mut_ptr().add(4) as *mut __m128i, _mm_alignr_epi8(other, folded, 8));
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
unsafe fn sha1_rounds(state: &mut [u32; 5], data: &[u8]) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    unsafe {
        let reversed = _mm_set_epi64x(0x0001_0203_0405_0607, 0x0809_0a0b_0c0d_0e0f);

        let mut abcd = _mm_shuffle_epi32(_mm_loadu_si128(state.as_ptr() as *const __m128i), 0x1b);
        let mut carry = _mm_set_epi32(state[4] as i32, 0, 0, 0);

        for block in data.chunks_exact(64) {
            let kept_abcd = abcd;
            let kept_carry = carry;

            let mut w = [_mm_setzero_si128(); 4];
            for (index, slot) in w.iter_mut().enumerate() {
                *slot = _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().add(index * 16) as *const __m128i), reversed);
            }

            macro_rules! quartet {
                ($quartet:literal, $function:literal $(, $step:ident)*) => {{
                    carry = _mm_sha1nexte_epu32(carry, w[$quartet % 4]);
                    let held = abcd;
                    abcd = _mm_sha1rnds4_epu32(abcd, carry, $function);
                    carry = held;
                    $(quartet!(@$step $quartet);)*
                }};
                (@extend $quartet:literal) => {{
                    w[($quartet + 1) % 4] = _mm_sha1msg2_epu32(w[($quartet + 1) % 4], w[$quartet % 4]);
                }};
                (@fold $quartet:literal) => {{
                    w[($quartet + 3) % 4] = _mm_sha1msg1_epu32(w[($quartet + 3) % 4], w[$quartet % 4]);
                }};
                (@mix $quartet:literal) => {{
                    w[($quartet + 2) % 4] = _mm_xor_si128(w[($quartet + 2) % 4], w[$quartet % 4]);
                }};
            }

            carry = _mm_add_epi32(carry, w[0]);
            let held = abcd;
            abcd = _mm_sha1rnds4_epu32(abcd, carry, 0);
            carry = held;

            quartet!(1, 0, fold);
            quartet!(2, 0, fold, mix);
            quartet!(3, 0, extend, fold, mix);
            quartet!(4, 0, extend, fold, mix);
            quartet!(5, 1, extend, fold, mix);
            quartet!(6, 1, extend, fold, mix);
            quartet!(7, 1, extend, fold, mix);
            quartet!(8, 1, extend, fold, mix);
            quartet!(9, 1, extend, fold, mix);
            quartet!(10, 2, extend, fold, mix);
            quartet!(11, 2, extend, fold, mix);
            quartet!(12, 2, extend, fold, mix);
            quartet!(13, 2, extend, fold, mix);
            quartet!(14, 2, extend, fold, mix);
            quartet!(15, 3, extend, fold, mix);
            quartet!(16, 3, extend, fold, mix);
            quartet!(17, 3, extend, mix);
            quartet!(18, 3, extend);
            quartet!(19, 3);

            carry = _mm_sha1nexte_epu32(carry, kept_carry);
            abcd = _mm_add_epi32(abcd, kept_abcd);
        }

        _mm_storeu_si128(state.as_mut_ptr() as *mut __m128i, _mm_shuffle_epi32(abcd, 0x1b));
        state[4] = _mm_extract_epi32(carry, 3) as u32;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2,neon")]
unsafe fn sha256_rounds(state: &mut [u32; 8], data: &[u8]) {
    use std::arch::aarch64::*;

    unsafe {
        let k = sha256::constants();

        let mut abcd = vld1q_u32(state.as_ptr());
        let mut efgh = vld1q_u32(state.as_ptr().add(4));

        for block in data.chunks_exact(64) {
            let kept_abcd = abcd;
            let kept_efgh = efgh;

            let mut w = [vdupq_n_u32(0); 4];
            for (index, slot) in w.iter_mut().enumerate() {
                *slot = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(index * 16))));
            }

            for quartet in 0..16 {
                let now = quartet % 4;
                let scheduled = vaddq_u32(w[now], vld1q_u32(k.as_ptr().add(quartet * 4)));

                let carried = abcd;
                abcd = vsha256hq_u32(abcd, efgh, scheduled);
                efgh = vsha256h2q_u32(efgh, carried, scheduled);

                if quartet < 12 {
                    w[now] = vsha256su1q_u32(vsha256su0q_u32(w[now], w[(quartet + 1) % 4]), w[(quartet + 2) % 4], w[(quartet + 3) % 4]);
                }
            }

            abcd = vaddq_u32(abcd, kept_abcd);
            efgh = vaddq_u32(efgh, kept_efgh);
        }

        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2,neon")]
unsafe fn sha1_rounds(state: &mut [u32; 5], data: &[u8]) {
    use std::arch::aarch64::*;

    const K: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];

    unsafe {
        let mut abcd = vld1q_u32(state.as_ptr());
        let mut e = state[4];

        for block in data.chunks_exact(64) {
            let kept_abcd = abcd;
            let kept_e = e;

            let mut w = [vdupq_n_u32(0); 4];
            for (index, slot) in w.iter_mut().enumerate() {
                *slot = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(index * 16))));
            }

            for quartet in 0..20 {
                let now = quartet % 4;
                let scheduled = vaddq_u32(w[now], vdupq_n_u32(K[quartet / 5]));

                let next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
                abcd = match quartet / 5 {
                    0 => vsha1cq_u32(abcd, e, scheduled),
                    2 => vsha1mq_u32(abcd, e, scheduled),
                    _ => vsha1pq_u32(abcd, e, scheduled),
                };
                e = next_e;

                if quartet < 16 {
                    w[now] = vsha1su1q_u32(vsha1su0q_u32(w[now], w[(quartet + 1) % 4], w[(quartet + 2) % 4]), w[(quartet + 3) % 4]);
                }
            }

            abcd = vaddq_u32(abcd, kept_abcd);
            e = e.wrapping_add(kept_e);
        }

        vst1q_u32(state.as_mut_ptr(), abcd);
        state[4] = e;
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sha512,avx")]
unsafe fn sha512_rounds(state: &mut [u64; 8], w: &[u64; 80]) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    unsafe {
        let k = sha512::constants();
        let [a, b, c, d, e, f, g, h] = *state;

        let mut trailing = _mm256_loadu_si256([h, g, d, c].as_ptr().cast());
        let mut leading = _mm256_loadu_si256([f, e, b, a].as_ptr().cast());

        for pair in 0..40 {
            let at = pair * 2;
            let scheduled = [k[at].wrapping_add(w[at]), k[at + 1].wrapping_add(w[at + 1])];
            let next = _mm256_sha512rnds2_epi64(trailing, leading, _mm_loadu_si128(scheduled.as_ptr().cast()));

            trailing = leading;
            leading = next;
        }

        let mut tail = [0u64; 4];
        let mut head = [0u64; 4];
        _mm256_storeu_si256(tail.as_mut_ptr().cast(), trailing);
        _mm256_storeu_si256(head.as_mut_ptr().cast(), leading);

        let letters = [head[3], head[2], tail[3], tail[2], head[1], head[0], tail[1], tail[0]];
        for (slot, value) in state.iter_mut().zip(letters) {
            *slot = slot.wrapping_add(value);
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3,neon")]
unsafe fn sha512_rounds(state: &mut [u64; 8], w: &[u64; 80]) {
    use std::arch::aarch64::*;

    unsafe {
        let k = sha512::constants();

        let mut pairs = [vld1q_u64(state.as_ptr()), vld1q_u64(state.as_ptr().add(2)), vld1q_u64(state.as_ptr().add(4)), vld1q_u64(state.as_ptr().add(6)), vdupq_n_u64(0)];
        let kept = [pairs[0], pairs[1], pairs[2], pairs[3]];

        for pair in 0..40 {
            let at = pair * 2;
            let summed = vaddq_u64(vld1q_u64(w.as_ptr().add(at)), vld1q_u64(k.as_ptr().add(at)));
            let scheduled = vextq_u64(summed, summed, 1);

            let fg = vextq_u64(pairs[2], pairs[3], 1);
            let de = vextq_u64(pairs[1], pairs[2], 1);

            let mut last = vaddq_u64(pairs[3], scheduled);
            last = vsha512hq_u64(last, fg, de);
            let carried = vaddq_u64(pairs[1], last);
            last = vsha512h2q_u64(last, pairs[1], pairs[0]);

            pairs = [last, pairs[0], carried, pairs[2], pairs[1]];
        }

        for (index, (pair, keep)) in pairs[..4].iter().zip(kept).enumerate() {
            vst1q_u64(state.as_mut_ptr().add(index * 2), vaddq_u64(*pair, keep));
        }
    }
}
