#![cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]

use std::sync::OnceLock;

use super::crc32::sliced;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::crc32::{over_x, power_of_x};

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const BLOCK: usize = 16;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const LANES: usize = 8;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const GROUP: usize = LANES * BLOCK;

/// The shortest input worth handing to the hardware path. Below it the
/// tables are as fast or faster.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) const MIN_BYTES: usize = 2 * BLOCK;

#[cfg(target_arch = "aarch64")]
pub(crate) const MIN_BYTES: usize = 8;

/// The pair of constants that carries a 128-bit value `distance` bytes
/// forward in the message: one for its low half, which lies 64 bits further
/// back, and one for its high half.
///
/// A carry-less product of two bit-reflected values comes out one bit low,
/// which dividing the constant by x beforehand makes up for. The 32-bit
/// constant sits in the top half of its 64-bit operand for the same reason
/// the polynomial does.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const fn carry(distance: usize) -> [u64; 2] { [(over_x(power_of_x(8 * distance as u64 + 64)) as u64) << 32, (over_x(power_of_x(8 * distance as u64)) as u64) << 32] }

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const CARRY_GROUP: [u64; 2] = carry(GROUP);

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const CARRY_BLOCK: [u64; 2] = carry(BLOCK);

/// What brings each lane but the last level with the last one.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const CARRY_LANE: [[u64; 2]; LANES - 1] = {
    let mut constants = [[0u64; 2]; LANES - 1];
    let mut lane = 0;
    while lane < LANES - 1 {
        constants[lane] = carry(BLOCK * (LANES - 1 - lane));
        lane += 1;
    }
    constants
};

/// Whether this CPU has the instructions the hardware path uses, and gives
/// the same answers with them as the tables do.
pub fn available() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let supported = super::cpu::clmul();
        #[cfg(target_arch = "aarch64")]
        let supported = super::cpu::crc();

        supported && agrees()
    })
}

fn agrees() -> bool {
    let mut data = [0u8; 700];
    for (index, slot) in data.iter_mut().enumerate() {
        *slot = (index as u8).wrapping_mul(37).wrapping_add(11);
    }

    // Every length through three groups and their tails, at a start that is
    // not aligned to anything.
    (MIN_BYTES..data.len() - 3).all(|len| {
        let slice = &data[3..3 + len];
        [u32::MAX, 0, 0xdead_beef].into_iter().all(|seed| {
            // SAFETY: `available` calls this only after the CPU reported the
            // instructions, and `slice` is at least `MIN_BYTES` long.
            unsafe { hardware(seed, slice) == sliced(seed, slice) }
        })
    })
}

/// Continue a CRC-32 over `data`, by the CPU's instructions where it has
/// them and the input is long enough to gain, and by the tables otherwise.
pub fn update(crc: u32, data: &[u8]) -> u32 {
    if data.len() < MIN_BYTES || !available() {
        return sliced(crc, data);
    }
    // SAFETY: `available` returned true, so the CPU has the instructions
    // `hardware` is compiled with, and `data` is at least `MIN_BYTES` long.
    unsafe { hardware(crc, data) }
}

/// # Safety
///
/// The CPU must have PCLMULQDQ and SSE2, and `data` must be at least
/// [`MIN_BYTES`] long.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "pclmulqdq,sse2")]
unsafe fn hardware(seed: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    debug_assert!(data.len() >= BLOCK);

    // SAFETY: every load is unaligned and reads sixteen bytes that the length
    // checks beside it have shown to be inside `data`; the store is into a
    // sixteen-byte array.
    unsafe {
        let load = |bytes: &[u8]| _mm_loadu_si128(bytes.as_ptr() as *const __m128i);
        let constants = |pair: [u64; 2]| _mm_set_epi64x(pair[1] as i64, pair[0] as i64);
        let forward = |value: __m128i, by: __m128i| _mm_xor_si128(_mm_clmulepi64_si128(value, by, 0x00), _mm_clmulepi64_si128(value, by, 0x11));

        // The register so far is the same as a message that starts with it,
        // so it is folded into the first four bytes and the rest starts
        // from zero.
        let seeded = _mm_cvtsi32_si128(seed as i32);
        let mut rest = data;

        let mut value = if rest.len() >= GROUP {
            // Eight lanes, each carried a whole group forward per step, so
            // that eight multiplications are in flight at once.
            let mut lanes = [_mm_setzero_si128(); LANES];
            for (lane, state) in lanes.iter_mut().enumerate() {
                *state = load(&rest[lane * BLOCK..]);
            }
            lanes[0] = _mm_xor_si128(lanes[0], seeded);
            rest = &rest[GROUP..];

            let by_group = constants(CARRY_GROUP);
            while rest.len() >= GROUP {
                for (lane, state) in lanes.iter_mut().enumerate() {
                    *state = _mm_xor_si128(forward(*state, by_group), load(&rest[lane * BLOCK..]));
                }
                rest = &rest[GROUP..];
            }

            let mut merged = lanes[LANES - 1];
            for (state, by) in lanes.iter().zip(CARRY_LANE) {
                merged = _mm_xor_si128(merged, forward(*state, constants(by)));
            }
            merged
        } else {
            let first = _mm_xor_si128(load(rest), seeded);
            rest = &rest[BLOCK..];
            first
        };

        let by_block = constants(CARRY_BLOCK);
        while rest.len() >= BLOCK {
            value = _mm_xor_si128(forward(value, by_block), load(rest));
            rest = &rest[BLOCK..];
        }

        // What is left is sixteen bytes standing for everything so far, and
        // a tail shorter than that. The tables finish both.
        let mut standing = [0u8; BLOCK];
        _mm_storeu_si128(standing.as_mut_ptr() as *mut __m128i, value);
        sliced(sliced(0, &standing), rest)
    }
}

/// # Safety
///
/// The CPU must have the CRC extension.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn hardware(crc: u32, data: &[u8]) -> u32 {
    use std::arch::aarch64::{__crc32b, __crc32d, __crc32h, __crc32w};

    let mut crc = crc;
    let mut chunks = data.chunks_exact(8);

    for chunk in &mut chunks {
        crc = __crc32d(crc, u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8])));
    }

    let mut rest = chunks.remainder();

    if rest.len() >= 4 {
        crc = __crc32w(crc, u32::from_le_bytes(rest[..4].try_into().unwrap_or([0; 4])));
        rest = &rest[4..];
    }

    if rest.len() >= 2 {
        crc = __crc32h(crc, u16::from_le_bytes(rest[..2].try_into().unwrap_or([0; 2])));
        rest = &rest[2..];
    }

    if let Some(&byte) = rest.first() {
        crc = __crc32b(crc, byte);
    }

    crc
}
