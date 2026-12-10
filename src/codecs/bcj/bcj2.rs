use std::io::{self, BufRead, BufReader, Read};

use crate::codecs::lzma::range::{Prob, RangeDecoder, probs};
use crate::utils::error::Result;

const PROB_COUNT: usize = 256 + 2;
const E9: usize = 256;
const CONDITIONAL: usize = 257;

fn filled<R: Read>(reader: &mut BufReader<R>) -> io::Result<&[u8]> {
    while let Err(e) = reader.fill_buf() {
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }

    reader.fill_buf()
}

fn first_candidate(window: &[u8], previous: u8) -> usize {
    let Some(&head) = window.first() else {
        return 0;
    };
    if head & 0xFE == 0xE8 || (previous == 0x0F && head & 0xF0 == 0x80) {
        return 0;
    }

    let mut at = 1usize;

    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2"))]
    {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::*;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::*;

        unsafe {
            let call = _mm_set1_epi8(0xE8u8 as i8);
            let ignore_low_bit = _mm_set1_epi8(0xFEu8 as i8);
            let conditional = _mm_set1_epi8(0x80u8 as i8);
            let ignore_low_nibble = _mm_set1_epi8(0xF0u8 as i8);
            let escape = _mm_set1_epi8(0x0Fu8 as i8);

            while at + 16 <= window.len() {
                let chunk = _mm_loadu_si128(window.as_ptr().add(at).cast());
                let behind = _mm_loadu_si128(window.as_ptr().add(at - 1).cast());

                let calls = _mm_cmpeq_epi8(_mm_and_si128(chunk, ignore_low_bit), call);
                let jumps = _mm_and_si128(_mm_cmpeq_epi8(_mm_and_si128(chunk, ignore_low_nibble), conditional), _mm_cmpeq_epi8(behind, escape));

                let found = _mm_movemask_epi8(_mm_or_si128(calls, jumps));
                if found != 0 {
                    return at + found.trailing_zeros() as usize;
                }
                at += 16;
            }
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::*;

        unsafe {
            let call = vdupq_n_u8(0xE8);
            let ignore_low_bit = vdupq_n_u8(0xFE);
            let conditional = vdupq_n_u8(0x80);
            let ignore_low_nibble = vdupq_n_u8(0xF0);
            let escape = vdupq_n_u8(0x0F);

            while at + 16 <= window.len() {
                let chunk = vld1q_u8(window.as_ptr().add(at));
                let behind = vld1q_u8(window.as_ptr().add(at - 1));

                let calls = vceqq_u8(vandq_u8(chunk, ignore_low_bit), call);
                let jumps = vandq_u8(vceqq_u8(vandq_u8(chunk, ignore_low_nibble), conditional), vceqq_u8(behind, escape));

                let hits = vorrq_u8(calls, jumps);
                let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(hits), 4);
                let found = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0) & 0x8888_8888_8888_8888;
                if found != 0 {
                    return at + (found.trailing_zeros() >> 2) as usize;
                }
                at += 16;
            }
        }
    }

    let mut behind = window[at - 1];
    while at < window.len() {
        let byte = window[at];
        if byte & 0xFE == 0xE8 || (behind == 0x0F && byte & 0xF0 == 0x80) {
            return at;
        }
        behind = byte;
        at += 1;
    }

    window.len()
}

pub(crate) struct Bcj2Decoder<S: Read> {
    main: BufReader<S>,
    call: BufReader<S>,
    jump: BufReader<S>,
    range: RangeDecoder<S>,
    probs: Vec<Prob>,
    previous: u8,
    position: u32,
    pending: [u8; 4],
    pending_at: usize,
    limit: u64,
    produced: u64,
    drained: bool,
}

impl<S: Read> Bcj2Decoder<S> {
    pub(crate) fn new(main: S, call: S, jump: S, range: S, limit: u64) -> Result<Self> { Ok(Bcj2Decoder { main: BufReader::new(main), call: BufReader::new(call), jump: BufReader::new(jump), range: RangeDecoder::new(range)?, probs: probs(PROB_COUNT), previous: 0, position: 0, pending: [0; 4], pending_at: 4, limit, produced: 0, drained: false }) }

    fn emit(&mut self, byte: u8, buf: &mut [u8], written: &mut usize) {
        buf[*written] = byte;
        *written += 1;
        self.position = self.position.wrapping_add(1);
        self.produced += 1;
    }
}

impl<S: Read> Read for Bcj2Decoder<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut written = 0;

        while written < buf.len() && self.produced < self.limit {
            if self.pending_at < 4 {
                let byte = self.pending[self.pending_at];
                self.pending_at += 1;
                self.emit(byte, buf, &mut written);
                continue;
            }
            if self.drained {
                break;
            }

            let room = (self.limit - self.produced).min((buf.len() - written) as u64) as usize;
            let (run, candidate) = {
                let buffered = filled(&mut self.main)?;
                if buffered.is_empty() {
                    self.drained = true;
                    break;
                }

                let window = &buffered[..room.min(buffered.len())];
                let found = first_candidate(window, self.previous);
                buf[written..written + found].copy_from_slice(&window[..found]);
                (found, window.get(found).copied())
            };

            self.main.consume(run);
            if run > 0 {
                self.previous = buf[written + run - 1];
                written += run;
                self.position = self.position.wrapping_add(run as u32);
                self.produced += run as u64;
            }

            let Some(byte) = candidate else {
                continue;
            };

            self.main.consume(1);
            self.emit(byte, buf, &mut written);

            let slot = match byte {
                0xE8 => self.previous as usize,
                0xE9 => E9,
                _ => CONDITIONAL,
            };
            if self.range.bit(&mut self.probs[slot]) == 0 {
                self.previous = byte;
                continue;
            }

            let mut absolute = [0u8; 4];
            if byte == 0xE8 {
                self.call.read_exact(&mut absolute)?;
            } else {
                self.jump.read_exact(&mut absolute)?;
            }

            let relative = u32::from_be_bytes(absolute).wrapping_sub(self.position.wrapping_add(4));
            self.pending = relative.to_le_bytes();
            self.pending_at = 0;
            self.previous = (relative >> 24) as u8;
        }

        Ok(written)
    }
}
