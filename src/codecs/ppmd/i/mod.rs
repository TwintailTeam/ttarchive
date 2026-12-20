pub(crate) mod model;
pub(crate) mod range;

use std::io::Read;

use crate::utils::error::{Error, Result, Unsupported};
use model::{Ppmd8, RESTORE_CUT_OFF, RESTORE_RESTART, SYM_END, SYM_ERROR};

const MIN_ORDER: u32 = 2;

fn start<R: Read>(mut inner: R, limit: crate::utils::limits::MemoryLimit) -> Result<Ppmd8<R>> {
    let mut head = [0u8; 2];
    inner.read_exact(&mut head).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed("ppmd entry has no parameter word") } else { Error::Io(e) })?;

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
    Ppmd8::new(inner, memory_mb << 20, order, restore)
}

pub fn decompress(data: &[u8], expected: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(expected));
    Reader::new(data, expected).read_to_end(&mut out)?;
    Ok(out)
}

enum Stage<R> {
    Start(R),
    Running(Box<Ppmd8<R>>),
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

    /// Refuse an entry whose model would need more than `limit`. The format
    /// lets an entry ask for up to 256 MiB.
    pub fn within(mut self, limit: crate::utils::limits::MemoryLimit) -> Self {
        self.limit = limit;
        self
    }

    fn decode(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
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

/// Hold the end of an entry to what its writer must have put there.
///
/// The entry's size says where the data stops, but the stream goes on: an
/// end mark, coded like any symbol, and then the bytes that flush the range
/// coder. A stream cut short, padded, or damaged past its last data symbol
/// still yields every byte of the data, so only looking at the end shows it.
/// 7-Zip asks the same four things of a ZIP entry.
fn finish<R: Read>(model: &mut Ppmd8<R>, expected: u64) -> std::io::Result<()> {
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
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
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
