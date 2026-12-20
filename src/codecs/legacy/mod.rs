//! The methods PKZIP used before deflate: Shrink, Reduce and Implode.
//!
//! Each is decoded as it is read. What a decoder holds is fixed by its method
//! and is a few hundred kilobytes at most: Shrink's table of strings, Reduce's
//! follower sets and Implode's trees, and for the last two the few kilobytes
//! of output a match can reach back into. Nothing grows with the entry.

pub(crate) mod bits;
pub(crate) mod implode;
pub(crate) mod reduce;
pub(crate) mod shrink;

use std::io::{self, Read};

use crate::codecs::Method;
use crate::utils::error::{Error, Result};

enum Decoder<R> {
    Shrink(Box<shrink::Decoder<R>>),
    Reduce(Box<reduce::Decoder<R>>),
    Implode(Box<implode::Decoder<R>>),
}

/// A reader of the bytes an entry in one of these methods unpacks to.
pub struct Reader<R> {
    decoder: Decoder<R>,
    /// How many more bytes the entry has, where its size is known.
    remaining: Option<u64>,
    started: bool,
    finished: bool,
    /// What went wrong, once something has: the decoder is not to be asked
    /// again, having stopped part of the way through a code.
    failed: Option<(io::ErrorKind, String)>,
}

impl<R: Read> Reader<R> {
    /// Decode `input` for as long as it has bits to give.
    ///
    /// None of these methods marks its own end, and the padding of the last
    /// byte can decode to a byte or more that was never packed, so this is
    /// for a caller that does not know the size. One that does should use
    /// [`Reader::exact`].
    pub fn new(method: Method, input: R, flags: u16) -> Result<Self> { Self::build(method, input, flags, None) }

    /// Decode an entry known to hold exactly `size` bytes, and stop there.
    ///
    /// The entry's recorded size is what ends it, as it is for unzip and
    /// 7-Zip. Fewer bytes come out only where the input runs dry first.
    /// Either way `input` is read to its own end before this reader reports
    /// the end of the entry, so that a source which checks itself there, as
    /// an encrypted entry does, gets to.
    pub fn exact(method: Method, input: R, flags: u16, size: u64) -> Result<Self> { Self::build(method, input, flags, Some(size)) }

    fn build(method: Method, input: R, flags: u16, remaining: Option<u64>) -> Result<Self> {
        let decoder = match method {
            Method::Shrink => Decoder::Shrink(Box::new(shrink::Decoder::new(input))),
            Method::Reduce(factor) => Decoder::Reduce(Box::new(reduce::Decoder::new(input, factor as u16 + 1)?)),
            Method::Implode => Decoder::Implode(Box::new(implode::Decoder::new(input, flags))),
            other => return Err(Error::malformed(format!("method {} is not a legacy method", other.code()))),
        };
        Ok(Reader { decoder, remaining, started: false, finished: false, failed: None })
    }

    fn step(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = match self.remaining {
            Some(remaining) => buf.len().min(usize::try_from(remaining).unwrap_or(usize::MAX)),
            None => buf.len(),
        };

        // The first call reads what the method puts ahead of its data, the
        // follower sets or the trees, even for an entry of no bytes: a stream
        // without them is malformed whatever it claims to hold.
        let count = if want == 0 && (self.started || matches!(self.decoder, Decoder::Shrink(_))) {
            0
        } else {
            self.started = true;
            match &mut self.decoder {
                Decoder::Shrink(decoder) => decoder.read(&mut buf[..want])?,
                Decoder::Reduce(decoder) => decoder.read(&mut buf[..want])?,
                Decoder::Implode(decoder) => decoder.read(&mut buf[..want])?,
            }
        };

        if let Some(remaining) = &mut self.remaining {
            *remaining -= count as u64;
        }
        if count == 0 {
            match &mut self.decoder {
                Decoder::Shrink(decoder) => decoder.bits.drain()?,
                Decoder::Reduce(decoder) => decoder.bits.drain()?,
                Decoder::Implode(decoder) => decoder.bits.drain()?,
            }
            self.finished = true;
        }
        Ok(count)
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some((kind, message)) = &self.failed {
            return Err(io::Error::new(*kind, message.clone()));
        }
        if buf.is_empty() || self.finished {
            return Ok(0);
        }

        self.step(buf).inspect_err(|error| self.failed = Some((error.kind(), error.to_string())))
    }
}

/// Decode `data` for as long as it has bits to give. See [`Reader::new`].
pub fn decompress(method: Method, data: &[u8], flags: u16, size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Reader::new(method, data, flags)?.read_to_end(&mut out)?;
    Ok(out)
}

/// Decode an entry known to hold exactly `expected` bytes, and stop there.
/// See [`Reader::exact`].
pub fn decompress_exact(method: Method, data: &[u8], flags: u16, expected: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(expected));
    Reader::exact(method, data, flags, expected)?.read_to_end(&mut out)?;
    Ok(out)
}
