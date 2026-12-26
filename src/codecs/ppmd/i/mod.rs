pub(crate) mod model;
pub(crate) mod range;

use std::io::{self, Read, Write};

use crate::codecs::Encoder;
use crate::codecs::ppmd::Counting;
use crate::utils::error::{Error, Result, Unsupported};
use model::{Ppmd8, RESTORE_CUT_OFF, RESTORE_RESTART, SYM_END, SYM_ERROR};
use range::{RangeDecoder, RangeEncoder};

const MIN_ORDER: u32 = 2;

fn start<R: Read>(mut inner: R, limit: crate::utils::limits::MemoryLimit) -> Result<Ppmd8<RangeDecoder<R>>> {
    let mut head = [0u8; 2];
    inner.read_exact(&mut head).map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { Error::malformed("ppmd entry has no parameter word") } else { Error::Io(e) })?;

    let word = u16::from_le_bytes(head) as u32;
    let order = (word & 0x0f) + 1;
    let memory_mb = ((word >> 4) & 0xff) + 1;
    let restore = word >> 12;

    if !(MIN_ORDER..=model::MAX_ORDER).contains(&order) {
        return Err(Error::malformed(format!("ppmd entry declares order {order}, outside 2..=16")));
    }
    if restore > RESTORE_CUT_OFF {
        return Err(Error::Unsupported(Unsupported::Other("a PPMd entry using the FREEZE restore method, whose two revisions disagree")));
    }
    debug_assert!(restore == RESTORE_RESTART || restore == RESTORE_CUT_OFF);

    limit.allow((memory_mb as u64) << 20, "the model a PPMd entry declares")?;
    Ppmd8::<RangeDecoder<R>>::new(inner, memory_mb << 20, order, restore)
}

fn settings(order: u32, memory_mb: u32, restore: u32) -> Result<u16> {
    if !(MIN_ORDER..=model::MAX_ORDER).contains(&order) {
        return Err(Error::malformed(format!("ppmd var. I cannot encode at order {order}, outside {MIN_ORDER}..={}", model::MAX_ORDER)));
    }
    if !(1..=256).contains(&memory_mb) {
        return Err(Error::malformed(format!("ppmd var. I cannot encode with a {memory_mb} MiB sub-allocator, outside 1..=256")));
    }
    if restore > RESTORE_CUT_OFF {
        return Err(Error::Unsupported(Unsupported::Other("a PPMd coder using the FREEZE restore method, whose two revisions disagree")));
    }
    Ok(((order - 1) | ((memory_mb - 1) << 4) | (restore << 12)) as u16)
}

pub fn compress(data: &[u8], order: u32, memory_mb: u32, restore: u32) -> Result<Vec<u8>> {
    let mut writer = Writer::new(Vec::new(), order, memory_mb, restore)?;
    writer.write_all(data)?;
    writer.into_inner()
}

pub struct Writer<W: Write> {
    model: Box<Ppmd8<RangeEncoder<Counting<W>>>>,
}

impl<W: Write> Writer<W> {
    pub fn new(inner: W, order: u32, memory_mb: u32, restore: u32) -> Result<Self> {
        let word = settings(order, memory_mb, restore)?;
        let mut counting = Counting::new(inner);
        counting.write_all(&word.to_le_bytes())?;
        let model = Ppmd8::<RangeEncoder<Counting<W>>>::new(counting, memory_mb << 20, order, restore)?;
        Ok(Writer { model: Box::new(model) })
    }

    pub fn into_inner(mut self) -> Result<W> {
        self.model.finish()?;
        Ok(self.model.into_inner().into_inner())
    }
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for &byte in buf {
            self.model.encode_symbol(i32::from(byte))?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl<W: Write> Encoder for Writer<W> {
    fn finish(mut self: Box<Self>) -> Result<u64> {
        self.model.finish()?;
        Ok(self.model.into_inner().written())
    }
}

pub fn decompress(data: &[u8], expected: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(expected));
    Reader::new(data, expected).read_to_end(&mut out)?;
    Ok(out)
}

enum Stage<R> {
    Start(R),
    Running(Box<Ppmd8<RangeDecoder<R>>>),
    Done,
    Failed,
}

pub struct Reader<R> {
    stage: Stage<R>,
    expected: u64,
    produced: u64,
    limit: crate::utils::limits::MemoryLimit,
}

impl<R: Read> Reader<R> {
    pub fn new(inner: R, expected: u64) -> Self { Reader { stage: Stage::Start(inner), expected, produced: 0, limit: crate::utils::limits::MemoryLimit::UNLIMITED } }

    pub fn within(mut self, limit: crate::utils::limits::MemoryLimit) -> Self {
        self.limit = limit;
        self
    }

    fn decode(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if matches!(self.stage, Stage::Start(_)) {
            let Stage::Start(inner) = std::mem::replace(&mut self.stage, Stage::Done) else { unreachable!("the stage was just checked") };
            self.stage = Stage::Running(Box::new(start(inner, self.limit)?));
        }

        let Stage::Running(model) = &mut self.stage else { return Ok(0) };

        let mut filled = 0usize;
        while filled < buf.len() && self.produced + (filled as u64) < self.expected {
            let symbol = model.decode_symbol();
            if symbol < 0 {
                if let Some(failure) = model.take_failure() {
                    return Err(failure);
                }
                if symbol == SYM_ERROR {
                    return Err(Error::malformed("ppmd stream is corrupt").into());
                }
                debug_assert_eq!(symbol, SYM_END);
                return Err(Error::malformed(format!("ppmd entry ends after {} bytes, not the {} it declares", self.produced + filled as u64, self.expected)).into());
            }
            buf[filled] = symbol as u8;
            filled += 1;
        }
        self.produced += filled as u64;

        if let Some(failure) = model.take_failure() {
            return Err(failure);
        }
        if self.produced >= self.expected {
            finish(model, self.expected)?;
            self.stage = Stage::Done;
        }
        Ok(filled)
    }
}

fn finish<R: Read>(model: &mut Ppmd8<RangeDecoder<R>>, expected: u64) -> io::Result<()> {
    let symbol = model.decode_symbol();
    if let Some(failure) = model.take_failure() {
        return Err(failure);
    }
    if symbol != SYM_END {
        return Err(Error::malformed(format!("ppmd entry does not end after the {expected} bytes it declares")).into());
    }
    if model.ran_dry() {
        return Err(Error::malformed("ppmd entry runs out of packed bytes before its end mark").into());
    }
    if !model.is_finished() {
        return Err(Error::malformed("ppmd entry does not end where its range coder does").into());
    }
    if !model.at_end()? {
        return Err(Error::malformed("ppmd entry has packed bytes left over after its end mark").into());
    }
    Ok(())
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if matches!(self.stage, Stage::Failed) {
            return Err(Error::malformed("the ppmd stream already failed and cannot be read further").into());
        }

        let result = self.decode(buf);
        if result.is_err() {
            self.stage = Stage::Failed;
        }
        result
    }
}
