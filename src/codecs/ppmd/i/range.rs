use std::io::{Read, Write};

use crate::utils::error::{Error, Result};

const TOP: u32 = 1 << 24;

const HELD: usize = 16 * 1024;
const BOT: u32 = 1 << 15;

pub(crate) const BIN_SCALE: u32 = 1 << 14;

pub(crate) struct RangeDecoder<R> {
    inner: R,
    range: u32,
    code: u32,
    low: u32,
    held: Vec<u8>,
    next: usize,
    exhausted: bool,
    failure: Option<std::io::Error>,
}

impl<R: Read> RangeDecoder<R> {
    pub(crate) fn new(mut inner: R) -> Result<Self> {
        let mut header = [0u8; 4];
        inner.read_exact(&mut header).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed("ppmd stream is too short to start") } else { Error::Io(e) })?;

        let code = u32::from_be_bytes(header);
        if code == u32::MAX {
            return Err(Error::malformed("ppmd stream begins with an impossible code value"));
        }

        Ok(RangeDecoder { inner, range: u32::MAX, code, low: 0, held: Vec::new(), next: 0, exhausted: false, failure: None })
    }

    #[inline]
    pub(crate) fn range(&self) -> u32 { self.range }
    #[inline]
    pub(crate) fn code(&self) -> u32 { self.code }
    #[inline]
    pub(crate) fn set_range(&mut self, range: u32) { self.range = range; }

    pub(crate) fn take_failure(&mut self) -> Option<std::io::Error> { self.failure.take() }

    pub(crate) fn is_finished(&self) -> bool { self.code == 0 }

    pub(crate) fn ran_dry(&self) -> bool { self.exhausted }

    pub(crate) fn at_end(&mut self) -> std::io::Result<bool> {
        if self.next < self.held.len() {
            return Ok(false);
        }
        if self.exhausted {
            return Ok(true);
        }
        let mut byte = [0u8; 1];
        loop {
            match self.inner.read(&mut byte) {
                Ok(0) => return Ok(true),
                Ok(_) => return Ok(false),
                Err(ref error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    #[inline]
    fn byte(&mut self) -> u8 {
        if let Some(&byte) = self.held.get(self.next) {
            self.next += 1;
            return byte;
        }
        self.refill()
    }

    #[cold]
    fn refill(&mut self) -> u8 {
        if self.exhausted {
            return 0;
        }
        self.held.resize(HELD, 0);
        loop {
            match self.inner.read(&mut self.held) {
                Ok(0) => break,
                Ok(n) => {
                    self.held.truncate(n);
                    self.next = 1;
                    return self.held[0];
                }
                Err(ref error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.failure = Some(error);
                    break;
                }
            }
        }
        self.held.clear();
        self.next = 0;
        self.exhausted = true;
        0
    }

    pub(crate) fn normalize(&mut self) {
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= TOP {
                if self.range >= BOT {
                    break;
                }
                self.range = self.low.wrapping_neg() & (BOT - 1);
            }
            self.code = (self.code << 8) | self.byte() as u32;
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    #[inline]
    pub(crate) fn normalize_remote(&mut self) { self.normalize(); }

    #[inline]
    pub(crate) fn threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range
    }

    #[inline]
    pub(crate) fn decode(&mut self, start: u32, size: u32) {
        let start = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(start);
        self.code = self.code.wrapping_sub(start);
        self.range = self.range.wrapping_mul(size);
    }

    #[inline]
    pub(crate) fn decode_bit1(&mut self, size0: u32) {
        self.low = self.low.wrapping_add(size0);
        self.code = self.code.wrapping_sub(size0);
        self.range = (self.range & !(BIN_SCALE - 1)).wrapping_sub(size0);
    }

    #[inline]
    pub(crate) fn correct_sum_range(&self, sum: &mut u32) {
        if *sum > self.range {
            *sum = self.range;
        }
    }
}

pub(crate) struct RangeEncoder<W> {
    inner: W,
    range: u32,
    low: u32,
}

impl<W: Write> RangeEncoder<W> {
    pub(crate) fn new(inner: W) -> Self { RangeEncoder { inner, range: u32::MAX, low: 0 } }

    #[inline]
    pub(crate) fn range(&self) -> u32 { self.range }
    #[inline]
    pub(crate) fn set_range(&mut self, range: u32) { self.range = range; }

    #[inline]
    pub(crate) fn correct_sum_range(&self, sum: &mut u32) {
        if *sum > self.range {
            *sum = self.range;
        }
    }

    #[inline]
    pub(crate) fn divide(&mut self, total: u32) { self.range /= total; }

    #[inline]
    pub(crate) fn encode(&mut self, start: u32, size: u32) {
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
    }

    #[inline]
    pub(crate) fn encode_bit1(&mut self, size0: u32) {
        self.low = self.low.wrapping_add(size0);
        self.range = (self.range & !(BIN_SCALE - 1)).wrapping_sub(size0);
    }

    pub(crate) fn normalize(&mut self) -> std::io::Result<()> {
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= TOP {
                if self.range >= BOT {
                    break;
                }
                self.range = self.low.wrapping_neg() & (BOT - 1);
            }
            self.inner.write_all(&[(self.low >> 24) as u8])?;
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> std::io::Result<()> {
        for _ in 0..4 {
            self.inner.write_all(&[(self.low >> 24) as u8])?;
            self.low <<= 8;
        }
        self.inner.flush()
    }

    pub(crate) fn into_inner(self) -> W { self.inner }
}
