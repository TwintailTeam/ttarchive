use std::io::Read;

use crate::utils::error::{Error, Result};

const TOP: u32 = 1 << 24;

/// How many packed bytes are read at once.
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

    /// The read error that ended the input, if one did. Without this a
    /// failing disk reads as a corrupt archive.
    pub(crate) fn take_failure(&mut self) -> Option<std::io::Error> { self.failure.take() }

    /// Whether the coder has come to rest, as it must once the end mark has
    /// been decoded.
    pub(crate) fn is_finished(&self) -> bool { self.code == 0 }

    /// Whether decoding has asked for bytes the input did not have.
    pub(crate) fn ran_dry(&self) -> bool { self.exhausted }

    /// Whether every byte of the input has been used.
    ///
    /// A coder that stops with packed bytes still unread was not given the
    /// stream it was written for. Finding out takes one more read, so this
    /// is for the end of decoding only.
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

    /// The next packed byte, or zero once there are no more. The coder is
    /// fed a byte at a time, so the bytes are read a block at a time and
    /// handed out from here.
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
