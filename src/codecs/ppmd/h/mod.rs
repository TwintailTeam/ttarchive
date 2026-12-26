pub(crate) mod model;
pub(crate) mod range;

use std::io::{self, Read, Write};

use crate::codecs::Encoder;
use crate::codecs::ppmd::Counting;
use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::limits::MemoryLimit;
use model::{Ppmd7, SYM_END, SYM_ERROR};
use range::RangeDecoder;
use range::RangeEncoder;

pub const MIN_MEM_SIZE: u32 = 2048;

pub const MAX_MEM_SIZE: u32 = u32::MAX - 12 * 3;

pub fn from_properties<R: Read>(inner: R, properties: &[u8], expected: u64) -> Result<Reader<R>> {
    let props: [u8; 5] = properties.try_into().map_err(|_| Error::malformed(format!("7z PPMd coder carries {} property bytes; the format has 5", properties.len())))?;

    let order = props[0] as u32;
    let mem_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
    Reader::new(inner, expected, order, mem_size)
}

fn settings(order: u32, mem_size: u32) -> Result<()> {
    if !(model::MIN_ORDER..=model::MAX_ORDER).contains(&order) {
        return Err(Error::malformed(format!("ppmd var. H cannot encode at order {order}, outside {}..={}", model::MIN_ORDER, model::MAX_ORDER)));
    }
    if mem_size < MIN_MEM_SIZE {
        return Err(Error::malformed(format!("ppmd var. H cannot encode with a {mem_size} byte sub-allocator, below the {MIN_MEM_SIZE} byte minimum")));
    }
    if mem_size > MAX_MEM_SIZE {
        return Err(Error::Unsupported(Unsupported::Other("a PPMd coder declaring a larger sub-allocator than the format has")));
    }
    Ok(())
}

pub fn compress(data: &[u8], order: u32, mem_size: u32) -> Result<Vec<u8>> {
    let mut writer = Writer::new(Vec::new(), order, mem_size)?;
    writer.write_all(data)?;
    writer.into_inner()
}

pub struct Writer<W: Write> {
    model: Box<Ppmd7<RangeEncoder<Counting<W>>>>,
}

impl<W: Write> Writer<W> {
    pub fn new(inner: W, order: u32, mem_size: u32) -> Result<Self> {
        settings(order, mem_size)?;
        let model = Ppmd7::<RangeEncoder<Counting<W>>>::new(Counting::new(inner), mem_size, order)?;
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
            self.model.encode_symbol(byte)?;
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

enum Stage<R> {
    Start(R),
    Running(Box<Ppmd7<RangeDecoder<R>>>),
    Done,
    Failed,
}

pub struct Reader<R> {
    stage: Stage<R>,
    order: u32,
    mem_size: u32,
    expected: u64,
    produced: u64,
    limit: MemoryLimit,
}

impl<R: Read> Reader<R> {
    pub fn new(inner: R, expected: u64, order: u32, mem_size: u32) -> Result<Self> {
        if !(model::MIN_ORDER..=model::MAX_ORDER).contains(&order) {
            return Err(Error::malformed(format!("ppmd var. H declares order {order}, outside {}..={}", model::MIN_ORDER, model::MAX_ORDER)));
        }
        if mem_size < MIN_MEM_SIZE {
            return Err(Error::malformed(format!("ppmd var. H declares a {mem_size} byte sub-allocator, below the {MIN_MEM_SIZE} byte minimum")));
        }
        if mem_size > MAX_MEM_SIZE {
            return Err(Error::Unsupported(Unsupported::Other("a PPMd coder declaring a larger sub-allocator than the format has")));
        }

        Ok(Reader { stage: Stage::Start(inner), order, mem_size, expected, produced: 0, limit: MemoryLimit::UNLIMITED })
    }

    pub fn within(mut self, limit: MemoryLimit) -> Self {
        self.limit = limit;
        self
    }
}

impl<R: Read> Reader<R> {
    fn decode(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if matches!(self.stage, Stage::Start(_)) {
            let Stage::Start(inner) = std::mem::replace(&mut self.stage, Stage::Done) else { unreachable!("the stage was just checked") };
            self.limit.allow(self.mem_size as u64, "the model a PPMd coder declares")?;
            self.stage = Stage::Running(Box::new(Ppmd7::<RangeDecoder<R>>::new(inner, self.mem_size, self.order)?));
        }
        let Stage::Running(model) = &mut self.stage else { return Ok(0) };

        let mut filled = 0usize;
        let mut produced = self.produced;
        let mut ended = false;

        while filled < buf.len() && produced < self.expected {
            let symbol = model.decode_symbol();
            if symbol < 0 {
                if symbol == SYM_ERROR {
                    if let Some(failure) = model.take_failure() {
                        return Err(failure);
                    }
                    return Err(Error::malformed("ppmd var. H stream is corrupt").into());
                }
                debug_assert_eq!(symbol, SYM_END);
                ended = true;
                break;
            }
            buf[filled] = symbol as u8;
            filled += 1;
            produced += 1;
        }

        let finished = model.is_finished();
        let ran_dry = model.ran_dry();
        self.produced = produced;

        if let Some(failure) = model.take_failure() {
            return Err(failure);
        }
        if ran_dry {
            return Err(Error::malformed(format!("ppmd var. H folder runs out of packed bytes after {produced} of the {} it declares", self.expected)).into());
        }

        if ended && produced < self.expected {
            return Err(Error::malformed(format!("ppmd var. H folder ended after {produced} bytes, not the {} it declares", self.expected)).into());
        }

        if produced >= self.expected {
            if !finished {
                return Err(Error::malformed("ppmd var. H folder does not end where its range coder does").into());
            }
            if !model.at_end()? {
                return Err(Error::malformed("ppmd var. H folder has packed bytes left over after its last symbol").into());
            }
            self.stage = Stage::Done;
        }
        Ok(filled)
    }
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
