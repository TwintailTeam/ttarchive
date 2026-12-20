use std::io::Read;

use crate::utils::error::{Error, Result};

pub(crate) const PROB_BITS: u32 = 11;
pub(crate) const PROB_INIT: u16 = (1 << PROB_BITS) / 2;
pub(crate) const MOVE_BITS: u32 = 5;
pub(crate) const TOP: u32 = 1 << 24;
const PROB_OFFSET: u32 = (1u32 << MOVE_BITS).wrapping_sub(1).wrapping_sub(1 << PROB_BITS);
const IN_BUF: usize = 64 * 1024;
pub(crate) const HEADER_LEN: usize = 5;

pub(crate) type Prob = u16;

pub(crate) fn probs(len: usize) -> Vec<Prob> { vec![PROB_INIT; len] }

pub(crate) struct RangeDecoder<R> {
    inner: R,
    data: Box<[u8]>,
    pos: usize,
    filled: usize,
    total: usize,
    range: u32,
    code: u32,
    exhausted: bool,
    synthetic: usize,
    failure: Option<std::io::Error>,
    lead: u8,
}

impl<R: Read> RangeDecoder<R> {
    pub(crate) fn new(inner: R) -> Result<Self> { RangeDecoder::with_buffer(inner, Vec::new().into_boxed_slice()) }

    pub(crate) fn with_buffer(mut inner: R, buffer: Box<[u8]>) -> Result<Self> {
        let mut header = [0u8; 5];
        inner.read_exact(&mut header).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed("lzma stream is too short to start") } else { Error::Io(e) })?;

        let data = if buffer.len() == IN_BUF { buffer } else { vec![0u8; IN_BUF].into_boxed_slice() };

        Ok(RangeDecoder { inner, data, pos: 0, filled: 0, total: 0, range: u32::MAX, code: u32::from_be_bytes([header[1], header[2], header[3], header[4]]), exhausted: false, synthetic: 0, failure: None, lead: header[0] })
    }

    pub(crate) fn into_buffer(self) -> Box<[u8]> { self.data }

    /// Whether a byte has been asked for that the input did not have.
    ///
    /// A complete stream holds every byte its decoder reads: the encoder
    /// flushes one for each the decoder is primed with. The zeros handed out
    /// past the end only keep the hot loop free of error paths, and anything
    /// decoded from them is not data.
    pub(crate) fn is_starved(&self) -> bool { self.synthetic > 0 }

    /// Why the input ran out: the read error that ended it, or truncation.
    pub(crate) fn starvation(&mut self) -> Error {
        match self.failure.take() {
            Some(error) => Error::Io(error),
            None => Error::malformed("lzma stream ends before the data it encodes"),
        }
    }

    /// Whether the stream opened with the zero byte every range encoder
    /// writes first.
    ///
    /// The byte carries no data, so a decoder can run without looking at it,
    /// but xz and 7-Zip both refuse a stream that starts with anything else.
    pub(crate) fn starts_clean(&self) -> bool { self.lead == 0 }

    /// Whether the coder has come to rest on the last byte of its input.
    ///
    /// An encoder flushes until nothing is left to tell apart, which leaves a
    /// decoder that has read every byte holding zero. Anything else means the
    /// bytes read so far are not the whole of what was encoded.
    pub(crate) fn is_settled(&self) -> bool { self.code == 0 }

    pub(crate) fn consumed(&self) -> usize { HEADER_LEN + self.total - (self.filled - self.pos) }

    pub(crate) fn into_parts(self) -> (R, Vec<u8>) {
        let leftover = self.data[self.pos..self.filled].to_vec();
        (self.inner, leftover)
    }

    #[inline]
    fn byte(&mut self) -> u8 {
        if self.pos < self.filled {
            let b = self.data[self.pos];
            self.pos += 1;
            return b;
        }
        self.refill()
    }

    #[cold]
    fn refill(&mut self) -> u8 {
        if self.exhausted {
            self.synthetic += 1;
            return 0;
        }
        loop {
            match self.inner.read(&mut self.data) {
                Ok(0) => {
                    self.exhausted = true;
                    self.synthetic += 1;
                    return 0;
                }
                Ok(n) => {
                    self.filled = n;
                    self.total += n;
                    self.pos = 1;
                    return self.data[0];
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.failure = Some(error);
                    self.exhausted = true;
                    self.synthetic += 1;
                    return 0;
                }
            }
        }
    }
}

pub(crate) struct Hot<'a, R> {
    rc: &'a mut RangeDecoder<R>,
    range: u32,
    code: u32,
}

impl<R: Read> RangeDecoder<R> {
    #[inline]
    pub(crate) fn hot(&mut self) -> Hot<'_, R> { Hot { range: self.range, code: self.code, rc: self } }

    #[inline]
    pub(crate) fn bit(&mut self, prob: &mut Prob) -> u32 {
        let mut hot = self.hot();
        let symbol = hot.bit(prob);
        hot.commit();
        symbol
    }
}

impl<R: Read> Hot<'_, R> {
    #[inline]
    pub(crate) fn commit(self) {
        self.rc.range = self.range;
        self.rc.code = self.code;
    }

    #[inline(always)]
    pub(crate) fn is_starved(&self) -> bool { self.rc.is_starved() }

    pub(crate) fn is_settled(&self) -> bool { self.code == 0 }

    pub(crate) fn starvation(&mut self) -> Error { self.rc.starvation() }

    #[inline(always)]
    fn normalize(&mut self) {
        if self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | self.rc.byte() as u32;
        }
    }

    #[inline(always)]
    pub(crate) fn bit(&mut self, prob: &mut Prob) -> u32 {
        let value = *prob as u32;
        let bound = (self.range >> PROB_BITS) * value;

        let symbol = if self.code < bound {
            self.range = bound;
            *prob = (value + (((1 << PROB_BITS) - value) >> MOVE_BITS)) as Prob;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob = (value - (value >> MOVE_BITS)) as Prob;
            1
        };

        self.normalize();
        symbol
    }

    #[inline(always)]
    pub(crate) fn bit_fed(&mut self, prob: &mut Prob) -> u32 {
        let value = *prob as u32;
        let mut bound = (self.range >> PROB_BITS) * value;

        let symbol = (self.code >= bound) as u32;
        let mask = 0u32.wrapping_sub(symbol);

        self.range &= mask;
        bound ^= mask;
        bound = bound.wrapping_sub(mask);
        self.range = self.range.wrapping_add(bound);
        bound &= mask;
        self.code = self.code.wrapping_add(bound);

        *prob = value.wrapping_sub(value.wrapping_add(PROB_OFFSET & !mask) >> MOVE_BITS) as Prob;

        self.normalize();
        symbol
    }

    #[inline(always)]
    pub(crate) fn direct_bits(&mut self, count: u32) -> u32 {
        let mut result = 0u32;
        for _ in 0..count {
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let mask = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & mask);
            self.normalize();
            result = (result << 1).wrapping_add(mask.wrapping_add(1));
        }
        result
    }

    #[inline(always)]
    pub(crate) fn tree<const BITS: u32>(&mut self, probs: &mut [Prob]) -> u32 {
        let probs = &mut probs[..1 << BITS];
        let mut node = 1u32;
        for _ in 0..BITS {
            node = (node << 1) + self.bit_fed(&mut probs[node as usize & ((1 << BITS) - 1)]);
        }
        node - (1 << BITS)
    }

    #[inline(always)]
    pub(crate) fn tree_reverse<const BITS: u32>(&mut self, probs: &mut [Prob]) -> u32 {
        let probs = &mut probs[..1 << BITS];
        let mut node = 1u32;
        let mut symbol = 0u32;
        for i in 0..BITS {
            let bit = self.bit_fed(&mut probs[node as usize & ((1 << BITS) - 1)]);
            node = (node << 1) + bit;
            symbol |= bit << i;
        }
        symbol
    }
}
