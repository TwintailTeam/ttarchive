use std::io::{Read, Write};

use crate::utils::error::{Error, Result};

const TOP: u32 = 1 << 24;

const HELD: usize = 16 * 1024;

pub(crate) const BIN_SHIFT: u32 = 14;

pub(crate) struct RangeDecoder<R> {
    inner: R,
    range: u32,
    code: u32,
    held: Vec<u8>,
    next: usize,
    exhausted: bool,
    failure: Option<std::io::Error>,
}

impl<R: Read> RangeDecoder<R> {
    pub(crate) fn new(mut inner: R) -> Result<Self> {
        let mut header = [0u8; 5];
        inner.read_exact(&mut header).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed("ppmd stream is too short to start") } else { Error::Io(e) })?;

        if header[0] != 0 {
            return Err(Error::malformed("ppmd var. H stream does not open with its zero byte"));
        }

        Ok(RangeDecoder { inner, range: u32::MAX, code: u32::from_be_bytes([header[1], header[2], header[3], header[4]]), held: Vec::new(), next: 0, exhausted: false, failure: None })
    }

    pub(crate) fn is_finished(&self) -> bool { self.code == 0 }

    pub(crate) fn ran_dry(&self) -> bool { self.exhausted }

    pub(crate) fn take_failure(&mut self) -> Option<std::io::Error> { self.failure.take() }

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

    fn normalize(&mut self) {
        if self.range < TOP {
            self.code = (self.code << 8) | self.byte() as u32;
            self.range <<= 8;
            if self.range < TOP {
                self.code = (self.code << 8) | self.byte() as u32;
                self.range <<= 8;
            }
        }
    }

    pub(crate) fn threshold(&mut self, total: u32) -> u32 {
        if total == 0 {
            return 0;
        }
        self.range /= total;
        self.code / self.range
    }

    pub(crate) fn decode(&mut self, start: u32, size: u32) {
        self.code = self.code.wrapping_sub(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalize();
    }

    pub(crate) fn decode_bit(&mut self, size0: u32) -> u32 {
        let bound = (self.range >> BIN_SHIFT).wrapping_mul(size0);
        let bit = if self.code < bound {
            self.range = bound;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            1
        };
        self.normalize();
        bit
    }
}

pub(crate) struct RangeEncoder<W> {
    inner: W,
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
}

impl<W: Write> RangeEncoder<W> {
    pub(crate) fn new(inner: W) -> Self { RangeEncoder { inner, low: 0, range: u32::MAX, cache: 0, cache_size: 1 } }

    fn shift_low(&mut self) -> std::io::Result<()> {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            let carry = (self.low >> 32) as u8;
            let mut byte = self.cache;
            loop {
                self.inner.write_all(&[byte.wrapping_add(carry)])?;
                byte = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low as u32).wrapping_shl(8) as u64;
        Ok(())
    }

    fn normalize(&mut self) -> std::io::Result<()> {
        while self.range < TOP {
            self.range <<= 8;
            self.shift_low()?;
        }
        Ok(())
    }

    pub(crate) fn encode(&mut self, start: u32, size: u32, total: u32) -> std::io::Result<()> {
        self.range /= total;
        self.low += start as u64 * self.range as u64;
        self.range = self.range.wrapping_mul(size);
        self.normalize()
    }

    pub(crate) fn encode_bit_0(&mut self, size0: u32) -> std::io::Result<()> {
        self.range = (self.range >> BIN_SHIFT).wrapping_mul(size0);
        self.normalize()
    }

    pub(crate) fn encode_bit_1(&mut self, size0: u32) -> std::io::Result<()> {
        let bound = (self.range >> BIN_SHIFT).wrapping_mul(size0);
        self.low += bound as u64;
        self.range -= bound;
        self.normalize()
    }

    pub(crate) fn finish(&mut self) -> std::io::Result<()> {
        for _ in 0..5 {
            self.shift_low()?;
        }
        self.inner.flush()
    }

    pub(crate) fn into_inner(self) -> W { self.inner }
}
