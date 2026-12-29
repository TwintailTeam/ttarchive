use crate::utils::error::{Error, Result};

pub struct BackwardBits<'a> {
    data: &'a [u8],
    container: u64,
    consumed: u32,
    at: usize,
}

impl<'a> BackwardBits<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self> {
        let last = *data.last().ok_or_else(|| Error::malformed("zstd bitstream is empty"))?;
        if last == 0 {
            return Err(Error::malformed("zstd bitstream ends in a zero byte, so its start cannot be located"));
        }

        let padding = last.leading_zeros() + 1;
        let (at, container) = if data.len() >= 8 {
            let at = data.len() - 8;
            (at, u64::from_le_bytes(data[at..].try_into().expect("the branch above leaves exactly eight bytes")))
        } else {
            let mut padded = [0u8; 8];
            padded[..data.len()].copy_from_slice(data);
            (0, u64::from_le_bytes(padded))
        };

        let consumed = 8 * (8 - data.len().min(8)) as u32 + padding;
        Ok(BackwardBits { data, container, consumed, at })
    }

    #[inline(always)]
    pub(crate) fn refill(&mut self) {
        if self.consumed > 64 {
            return;
        }

        let back = ((self.consumed >> 3) as usize).min(self.at);
        if back > 0 {
            self.at -= back;
            self.consumed -= 8 * back as u32;
            self.container = u64::from_le_bytes(self.data[self.at..self.at + 8].try_into().expect("at stays eight bytes short of the end"));
        }
    }

    pub(crate) fn is_exhausted(&self) -> bool { self.consumed > 64 }

    pub(crate) fn is_finished(&self) -> bool { self.consumed == 64 && self.at == 0 }

    #[inline(always)]
    fn look(&self, count: u32) -> u64 { (self.container.wrapping_shl(self.consumed) >> 1) >> (63 - count) }

    #[inline]
    pub(crate) fn peek(&mut self, count: u32) -> u64 {
        if self.consumed + count < 64 {
            return self.look(count);
        }
        self.peek_refilled(count)
    }

    #[cold]
    fn peek_refilled(&mut self, count: u32) -> u64 {
        if count == 0 {
            return 0;
        }
        self.refill();

        if self.consumed >= 64 {
            return 0;
        }

        let available = 64 - self.consumed;
        if available >= count { if count < 64 { self.look(count) } else { self.container.wrapping_shl(self.consumed) } } else { self.look(available) << (count - available) }
    }

    #[inline]
    pub fn consume(&mut self, count: u32) { self.consumed = self.consumed.saturating_add(count); }

    #[inline(always)]
    pub(crate) fn take(&mut self, count: u32) -> u64 {
        let value = self.look(count);
        self.consumed += count;
        value
    }

    #[inline]
    pub fn bits(&mut self, count: u32) -> u64 {
        let value = self.peek(count);
        self.consume(count);
        value
    }
}

#[derive(Default)]
pub struct BitWriter {
    out: Vec<u8>,
    container: u64,
    held: u32,
}

impl BitWriter {
    pub fn new() -> Self { BitWriter::default() }

    pub fn add(&mut self, value: u64, count: u32) {
        if count == 0 {
            return;
        }

        let masked = if count >= 64 { value } else { value & ((1u64 << count) - 1) };
        self.container |= masked << self.held;
        self.held += count;

        while self.held >= 8 {
            self.out.push(self.container as u8);
            self.container >>= 8;
            self.held -= 8;
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.add(1, 1);
        if self.held > 0 {
            self.out.push(self.container as u8);
        }
        self.out
    }
}
