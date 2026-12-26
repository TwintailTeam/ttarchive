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

pub struct Reader<R> {
    decoder: Decoder<R>,
    remaining: Option<u64>,
    started: bool,
    finished: bool,
    failed: Option<(io::ErrorKind, String)>,
}

impl<R: Read> Reader<R> {
    pub fn new(method: Method, input: R, flags: u16) -> Result<Self> { Self::build(method, input, flags, None) }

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

pub fn decompress(method: Method, data: &[u8], flags: u16, size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Reader::new(method, data, flags)?.read_to_end(&mut out)?;
    Ok(out)
}

pub fn decompress_exact(method: Method, data: &[u8], flags: u16, expected: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(expected));
    Reader::exact(method, data, flags, expected)?.read_to_end(&mut out)?;
    Ok(out)
}
