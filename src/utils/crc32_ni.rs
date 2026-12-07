#![cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]

use std::sync::OnceLock;

use super::crc32::sliced;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::crc32::{ONE, inverse_power_of_x, multiply, over_x, power_of_x, times_x};

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const BLOCK: usize = 16;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const LANES: usize = 8;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const GROUP: usize = LANES * BLOCK;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) const MIN_BYTES: usize = GROUP * 4;

#[cfg(target_arch = "aarch64")]
pub(crate) const MIN_BYTES: usize = 8;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const AHEAD: u32 = power_of_x(64);

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const RESIDUE: u32 = power_of_x(32);

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const BEHIND: u32 = inverse_power_of_x(32);

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const FOLD_LOW: u32 = over_x(power_of_x(8 * GROUP as u64 + 64));

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const FOLD_HIGH: u32 = over_x(power_of_x(8 * GROUP as u64));

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const LANE_SHIFT: [u32; LANES] = lane_shifts();

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const fn lane_shifts() -> [u32; LANES] {
    let mut shifts = [0u32; LANES];
    let mut lane = 0;
    while lane < LANES {
        shifts[lane] = power_of_x(8 * BLOCK as u64 * (LANES - 1 - lane) as u64);
        lane += 1;
    }
    shifts
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const fn widened(value: u32) -> u64 { (value as u64) << 32 }

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const fn narrowed(value: u64) -> u32 {
    let mut result = 0u32;
    let mut term = ONE;
    let mut power = 0;

    while power < 64 {
        if value >> (63 - power) & 1 == 1 {
            result ^= term;
        }
        term = times_x(term);
        power += 1;
    }

    result
}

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
    let mut data = [0u8; MIN_BYTES * 3 + 37];
    for (index, slot) in data.iter_mut().enumerate() {
        *slot = (index as u8).wrapping_mul(37).wrapping_add(11);
    }

    [MIN_BYTES, MIN_BYTES + 1, MIN_BYTES + 7, MIN_BYTES * 2, MIN_BYTES * 3 - 7, data.len()].into_iter().all(|len| {
        let slice = &data[..len];
        [u32::MAX, 0, 0xdead_beef].into_iter().all(|seed| update(seed, slice) == sliced(seed, slice))
    })
}

pub fn update(crc: u32, data: &[u8]) -> u32 {
    if data.len() < MIN_BYTES {
        return sliced(crc, data);
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        let covered = data.len() / GROUP * GROUP;
        let folded = unsafe { fold(crc, &data[..covered]) };
        sliced(folded, &data[covered..])
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        native(crc, data)
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "pclmulqdq,sse2")]
unsafe fn fold(seed: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    unsafe {
        let constants = _mm_set_epi64x(widened(FOLD_HIGH) as i64, widened(FOLD_LOW) as i64);

        let mut lanes = [_mm_setzero_si128(); LANES];
        lanes[LANES - 1] = _mm_set_epi64x(widened(multiply(seed, BEHIND)) as i64, 0);

        for group in data.chunks_exact(GROUP) {
            for (lane, state) in lanes.iter_mut().enumerate() {
                let block = group.as_ptr().add(lane * BLOCK) as *const __m128i;
                let low = _mm_clmulepi64_si128(*state, constants, 0x00);
                let high = _mm_clmulepi64_si128(*state, constants, 0x11);
                *state = _mm_xor_si128(_mm_xor_si128(low, high), _mm_loadu_si128(block));
            }
        }

        let mut total = 0u32;
        for (lane, state) in lanes.iter().enumerate() {
            let low = _mm_cvtsi128_si64(*state) as u64;
            let high = _mm_extract_epi64(*state, 1) as u64;
            total ^= multiply(multiply(narrowed(low), AHEAD) ^ narrowed(high), LANE_SHIFT[lane]);
        }

        multiply(total, RESIDUE)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn native(crc: u32, data: &[u8]) -> u32 {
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
