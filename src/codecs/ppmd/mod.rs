pub mod h;
pub mod i;

use std::io::{self, Write};

pub(crate) fn fit_model(requested: u32, floor: u32, data_len: u64) -> u32 {
    let mut size = floor;
    while size < requested && u64::from(size) < data_len.saturating_mul(16) {
        size <<= 1;
    }
    size.min(requested)
}

pub(crate) struct Counting<W> {
    inner: W,
    written: u64,
}

impl<W> Counting<W> {
    pub(crate) fn new(inner: W) -> Self { Counting { inner, written: 0 } }

    pub(crate) fn written(&self) -> u64 { self.written }

    pub(crate) fn into_inner(self) -> W { self.inner }
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.inner.write_all(buf)?;
        self.written += buf.len() as u64;
        Ok(())
    }
}
