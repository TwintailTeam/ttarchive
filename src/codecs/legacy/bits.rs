use std::io::{self, Read};

use crate::utils::error::Error;

/// How much packed input is read ahead of the decoder.
const BUFFER: usize = 32 * 1024;

/// Bits in the order the PKZIP 1 methods read them, lowest bit of each byte
/// first, drawn from a reader a buffer at a time.
pub(crate) struct BitReader<R> {
    input: R,
    buffer: Box<[u8]>,
    pos: usize,
    len: usize,
    accumulator: u64,
    held: u32,
    ended: bool,
}

impl<R: Read> BitReader<R> {
    pub(crate) fn new(input: R) -> Self { BitReader { input, buffer: vec![0u8; BUFFER].into_boxed_slice(), pos: 0, len: 0, accumulator: 0, held: 0, ended: false } }

    /// Top the accumulator up to at least 56 bits, or to all the input has
    /// left. A read that fails leaves everything as it was.
    #[inline]
    fn fill(&mut self) -> io::Result<()> {
        // Eight bytes at once where the buffer has them: as many whole bytes
        // as there is room for are kept, and the rest is masked off again.
        if self.held <= 56 && self.len - self.pos >= 8 {
            let ahead = u64::from_le_bytes(self.buffer[self.pos..self.pos + 8].try_into().expect("eight bytes"));
            let take = (63 - self.held) / 8;
            self.accumulator |= ahead << self.held;
            self.held += take * 8;
            self.accumulator &= (1u64 << self.held) - 1;
            self.pos += take as usize;
            return Ok(());
        }
        self.fill_slowly()
    }

    /// [`Self::fill`] a byte at a time, reading more of the input as it is
    /// needed: for the last few bytes of each buffer and of the stream.
    #[inline(never)]
    fn fill_slowly(&mut self) -> io::Result<()> {
        while self.held <= 56 {
            if self.pos == self.len {
                if self.ended {
                    break;
                }
                match self.input.read(&mut self.buffer) {
                    Ok(0) => {
                        self.ended = true;
                        break;
                    }
                    Ok(n) => {
                        self.pos = 0;
                        self.len = n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }

            // Whole bytes at a time while there are eight of them to take.
            let room = ((64 - self.held) / 8) as usize;
            let take = room.min(self.len - self.pos);
            for &byte in &self.buffer[self.pos..self.pos + take] {
                self.accumulator |= (byte as u64) << self.held;
                self.held += 8;
            }
            self.pos += take;
        }
        Ok(())
    }

    /// The next `count` bits, at most 32, or `None` where the input ends
    /// before it has that many.
    #[inline]
    pub(crate) fn bits(&mut self, count: u32) -> io::Result<Option<u32>> {
        if self.held < count {
            self.fill()?;
            if self.held < count {
                return Ok(None);
            }
        }
        let value = (self.accumulator & ((1u64 << count) - 1)) as u32;
        self.accumulator >>= count;
        self.held -= count;
        Ok(Some(value))
    }

    #[inline]
    pub(crate) fn bit(&mut self) -> io::Result<Option<u32>> { self.bits(1) }

    /// The next `count` bits without taking them, and how many of them the
    /// input really had: past its end they read as zeros.
    #[inline]
    pub(crate) fn peek(&mut self, count: u32) -> io::Result<(u32, u32)> {
        if self.held < count {
            self.fill()?;
        }
        Ok(((self.accumulator & ((1u64 << count) - 1)) as u32, self.held.min(count)))
    }

    /// Take `count` bits that a `peek` has shown to be there.
    #[inline]
    pub(crate) fn skip(&mut self, count: u32) {
        debug_assert!(count <= self.held);
        self.accumulator >>= count;
        self.held -= count;
    }

    pub(crate) fn need(&mut self, count: u32, what: &str) -> io::Result<u32> {
        match self.bits(count)? {
            Some(value) => Ok(value),
            None => Err(Error::malformed(format!("stream ends in the middle of {what}")).into()),
        }
    }

    /// Read the input to its end and throw away what is left of it.
    ///
    /// An entry ends at its recorded size, which can be before its packed
    /// bytes do. A source that checks itself where it ends, as an encrypted
    /// entry does its authentication code, must still be read that far.
    pub(crate) fn drain(&mut self) -> io::Result<()> {
        self.pos = 0;
        self.len = 0;
        self.accumulator = 0;
        self.held = 0;
        while !self.ended {
            match self.input.read(&mut self.buffer) {
                Ok(0) => self.ended = true,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}
