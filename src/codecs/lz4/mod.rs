pub(crate) mod block;
pub mod encode;

use std::io::Read;

use crate::codecs::lz4::block::WINDOW;
use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::xxhash::XxHash32;

pub use crate::codecs::lz4::block::{compress_block, compress_block_with, decompress_block, decompress_block_with};

const MAGIC: u32 = 0x184D_2204;
const LEGACY_MAGIC: u32 = 0x184C_2102;
const SKIPPABLE_MAGIC_LOW: u32 = 0x184D_2A50;
const SKIPPABLE_MAGIC_HIGH: u32 = 0x184D_2A5F;

const LEGACY_BLOCK: usize = 8 << 20;
const STORED: u32 = 1 << 31;

const LINKED_ROOM: usize = WINDOW;

pub(crate) fn is_lz4(prefix: &[u8]) -> bool { prefix.first_chunk().is_some_and(|magic| matches!(u32::from_le_bytes(*magic), MAGIC | LEGACY_MAGIC)) }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockSize {
    Max64KiB,
    Max256KiB,
    Max1MiB,
    #[default]
    Max4MiB,
}

impl BlockSize {
    pub const ALL: [BlockSize; 4] = [BlockSize::Max64KiB, BlockSize::Max256KiB, BlockSize::Max1MiB, BlockSize::Max4MiB];

    pub fn bytes(self) -> usize {
        match self {
            BlockSize::Max64KiB => 64 << 10,
            BlockSize::Max256KiB => 256 << 10,
            BlockSize::Max1MiB => 1 << 20,
            BlockSize::Max4MiB => 4 << 20,
        }
    }

    fn code(self) -> u8 {
        match self {
            BlockSize::Max64KiB => 4,
            BlockSize::Max256KiB => 5,
            BlockSize::Max1MiB => 6,
            BlockSize::Max4MiB => 7,
        }
    }
}

struct Descriptor {
    linked: bool,
    block_checksum: bool,
    content_checksum: bool,
    content_size: Option<u64>,
    dictionary_id: Option<u32>,
    block_size: BlockSize,
}

pub fn decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Reader::new(data, size_hint as u64).read_to_end(&mut out)?;
    Ok(out)
}

pub fn decompress_within(data: &[u8], size_hint: usize, window: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Reader::new(data, size_hint as u64).limit_window(window).read_to_end(&mut out)?;
    Ok(out)
}

pub fn decompress_to<R: Read, W: std::io::Write>(input: R, output: &mut W) -> Result<u64> { Reader::new(input, 0).drain_to(output) }

pub fn decompress_to_within<R: Read, W: std::io::Write>(input: R, output: &mut W, window: u64) -> Result<u64> { Reader::new(input, 0).limit_window(window).drain_to(output) }

enum Open {
    Frame(Descriptor),
    Legacy,
}

struct Dictionary {
    bytes: Vec<u8>,
    id: Option<u32>,
}

pub struct Reader<R> {
    inner: R,
    open: Option<Open>,
    finished: bool,
    allowed_block: u64,
    dictionary: Option<Dictionary>,
    body: Vec<u8>,
    out: Vec<u8>,
    floor: usize,
    read: usize,
    filled: usize,
    decoded: u64,
    digest: XxHash32,
    produced: u64,
}

impl<R: Read> Reader<R> {
    pub fn new(inner: R, _size_hint: u64) -> Self { Reader { inner, open: None, finished: false, allowed_block: u64::MAX, dictionary: None, body: Vec::new(), out: Vec::new(), floor: 0, read: 0, filled: 0, decoded: 0, digest: XxHash32::new(0), produced: 0 } }

    pub fn limit_window(mut self, bytes: u64) -> Self {
        self.allowed_block = bytes;
        self
    }

    pub fn with_dictionary(mut self, dictionary: &[u8], id: Option<u32>) -> Self {
        self.dictionary = Some(Dictionary { bytes: block::tail(dictionary).to_vec(), id });
        self
    }

    pub fn produced(&self) -> u64 { self.produced }

    pub fn drain_to<W: std::io::Write>(&mut self, output: &mut W) -> Result<u64> {
        let start = self.produced;
        while self.advance()? {
            output.write_all(&self.out[self.read..self.filled])?;
            self.produced += (self.filled - self.read) as u64;
            self.read = self.filled;
        }
        Ok(self.produced - start)
    }

    fn advance(&mut self) -> Result<bool> {
        while self.read == self.filled && !self.finished {
            match &self.open {
                None => self.start_frame()?,
                Some(Open::Frame(_)) => self.frame_block()?,
                Some(Open::Legacy) => self.legacy_block()?,
            }
        }
        Ok(self.read < self.filled)
    }

    fn exactly(&mut self, buf: &mut [u8], what: &str) -> Result<()> {
        match self.whole_or_none(buf, what)? {
            true => Ok(()),
            false => Err(Error::malformed(format!("lz4 stream ends before {what}"))),
        }
    }

    fn whole_or_none(&mut self, buf: &mut [u8], what: &str) -> Result<bool> {
        let mut filled = 0usize;
        while filled < buf.len() {
            match self.inner.read(&mut buf[filled..]) {
                Ok(0) if filled == 0 => return Ok(false),
                Ok(0) => return Err(Error::malformed(format!("lz4 stream ends inside {what}"))),
                Ok(n) => filled += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::from(e)),
            }
        }
        Ok(true)
    }

    fn word(&mut self, what: &str) -> Result<u32> {
        let mut bytes = [0u8; 4];
        self.exactly(&mut bytes, what)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn start_frame(&mut self) -> Result<()> {
        let mut magic = [0u8; 4];
        if !self.whole_or_none(&mut magic, "a frame's magic number")? {
            self.finished = true;
            return Ok(());
        }
        self.start_frame_of(u32::from_le_bytes(magic))
    }

    fn start_frame_of(&mut self, magic: u32) -> Result<()> {
        self.open = None;
        match magic {
            MAGIC => {
                let descriptor = self.descriptor()?;
                self.prepare(descriptor.block_size.bytes())?;
                self.recall(&descriptor)?;
                self.open = Some(Open::Frame(descriptor));
            }
            LEGACY_MAGIC => {
                self.prepare(LEGACY_BLOCK)?;
                self.open = Some(Open::Legacy);
            }
            SKIPPABLE_MAGIC_LOW..=SKIPPABLE_MAGIC_HIGH => {
                let size = self.word("a skippable frame's length")? as u64;
                if std::io::copy(&mut (&mut self.inner).take(size), &mut std::io::sink())? < size {
                    return Err(Error::malformed("lz4 stream ends inside a skippable frame"));
                }
            }
            other => return Err(Error::malformed(format!("not an lz4 frame: magic {other:#010x}"))),
        }
        Ok(())
    }

    fn descriptor(&mut self) -> Result<Descriptor> {
        let mut held = [0u8; 15];
        self.exactly(&mut held[..2], "a frame descriptor")?;
        let (flags, sizes) = (held[0], held[1]);

        if flags >> 6 != 1 {
            return Err(Error::Unsupported(Unsupported::Other("an LZ4 frame of a version other than 1")));
        }
        if flags & 0x02 != 0 || sizes & 0x8F != 0 {
            return Err(Error::Unsupported(Unsupported::Other("an LZ4 frame that sets a reserved bit")));
        }
        let block_size = match sizes >> 4 {
            4 => BlockSize::Max64KiB,
            5 => BlockSize::Max256KiB,
            6 => BlockSize::Max1MiB,
            7 => BlockSize::Max4MiB,
            _ => return Err(Error::Unsupported(Unsupported::Other("an LZ4 frame with an undefined block size"))),
        };

        let sized = flags & 0x08 != 0;
        let named = flags & 0x01 != 0;
        let end = 2 + 8 * usize::from(sized) + 4 * usize::from(named);
        self.exactly(&mut held[2..end + 1], "the rest of a frame descriptor")?;

        if held[end] != (XxHash32::hash(&held[..end]) >> 8) as u8 {
            return Err(Error::malformed("lz4 frame descriptor failed its checksum"));
        }

        let content_size = sized.then(|| u64::from_le_bytes(held[2..10].try_into().expect("eight bytes")));
        let dictionary_id = named.then(|| u32::from_le_bytes(held[end - 4..end].try_into().expect("four bytes")));
        Ok(Descriptor { linked: flags & 0x20 == 0, block_checksum: flags & 0x10 != 0, content_checksum: flags & 0x04 != 0, content_size, dictionary_id, block_size })
    }

    fn prepare(&mut self, block: usize) -> Result<()> {
        if block as u64 > self.allowed_block {
            return Err(Error::MemoryLimit { needed: block as u64, limit: self.allowed_block, what: "the blocks an LZ4 frame declares" });
        }
        let room = WINDOW + block + LINKED_ROOM;
        if self.out.len() < room {
            self.out = vec![0u8; room];
        }
        self.floor = WINDOW;
        self.read = WINDOW;
        self.filled = WINDOW;
        self.decoded = 0;
        self.digest = XxHash32::new(0);
        Ok(())
    }

    fn recall(&mut self, descriptor: &Descriptor) -> Result<()> {
        let wanted = descriptor.dictionary_id.filter(|id| *id != 0);
        let Some(dictionary) = &self.dictionary else {
            return match wanted {
                Some(_) => Err(Error::Unsupported(Unsupported::Other("an LZ4 frame that requires an external dictionary"))),
                None => Ok(()),
            };
        };
        if let (Some(wanted), Some(given)) = (wanted, dictionary.id)
            && wanted != given
        {
            return Err(Error::malformed(format!("lz4 frame needs dictionary {wanted}, not {given}")));
        }
        self.floor = WINDOW - dictionary.bytes.len();
        self.out[self.floor..WINDOW].copy_from_slice(&dictionary.bytes);
        Ok(())
    }

    fn body(&mut self, size: usize) -> Result<Vec<u8>> {
        let mut body = std::mem::take(&mut self.body);
        body.resize(size, 0);
        if size > 0 {
            self.exactly(&mut body, "the bytes a block declares")?;
        }
        Ok(body)
    }

    fn make_way(&mut self, linked: bool, block: usize) {
        if !linked {
            self.read = WINDOW;
            self.filled = WINDOW;
        } else if self.out.len() - self.filled < block {
            let kept = (self.filled - self.floor).min(WINDOW);
            self.out.copy_within(self.filled - kept..self.filled, WINDOW - kept);
            self.floor = WINDOW - kept;
            self.read = WINDOW;
            self.filled = WINDOW;
        }
    }

    fn frame_block(&mut self) -> Result<()> {
        let word = self.word("a block's size")?;
        let Some(Open::Frame(frame)) = &self.open else { return Err(Error::malformed("internal: no lz4 frame is open")) };
        let (linked, checked, hashed, limit) = (frame.linked, frame.block_checksum, frame.content_checksum, frame.block_size.bytes());

        if word == 0 {
            return self.finish_frame();
        }

        let size = (word & !STORED) as usize;
        if size > limit {
            return Err(Error::malformed(format!("lz4 block claims {size} bytes, past the {limit} its frame allows")));
        }
        let body = self.body(size)?;
        if checked && self.word("a block's checksum")? != XxHash32::hash(&body) {
            return Err(Error::malformed("lz4 block failed its checksum"));
        }

        self.make_way(linked, limit);
        let start = self.filled;
        let end = if word & STORED != 0 {
            self.out[start..start + size].copy_from_slice(&body);
            start + size
        } else {
            block::decode(&body, &mut self.out[..start + limit], start, self.floor)?
        };
        self.body = body;

        if hashed {
            self.digest.update(&self.out[start..end]);
        }
        self.filled = end;
        self.decoded += (end - start) as u64;
        Ok(())
    }

    fn finish_frame(&mut self) -> Result<()> {
        let Some(Open::Frame(frame)) = self.open.take() else { return Err(Error::malformed("internal: no lz4 frame is open")) };

        if let Some(want) = frame.content_size
            && self.decoded != want
        {
            return Err(Error::malformed(format!("lz4 frame produced {} bytes, not the {want} its header declared", self.decoded)));
        }
        if frame.content_checksum && self.word("a frame's checksum")? != self.digest.finish() {
            return Err(Error::malformed("lz4 frame failed its content checksum"));
        }
        Ok(())
    }

    fn legacy_block(&mut self) -> Result<()> {
        let mut word = [0u8; 4];
        if !self.whole_or_none(&mut word, "a legacy block's size")? {
            self.open = None;
            self.finished = true;
            return Ok(());
        }

        let word = u32::from_le_bytes(word);
        match word {
            0 => {
                self.open = None;
                return Ok(());
            }
            MAGIC | LEGACY_MAGIC | SKIPPABLE_MAGIC_LOW..=SKIPPABLE_MAGIC_HIGH => return self.start_frame_of(word),
            _ => {}
        }

        let limit = LEGACY_BLOCK + LEGACY_BLOCK / 255 + 16;
        if word as usize > limit {
            return Err(Error::malformed(format!("lz4 legacy block claims {word} bytes, past the {limit} one can take")));
        }
        let body = self.body(word as usize)?;
        self.make_way(false, LEGACY_BLOCK);
        self.filled = block::decode(&body, &mut self.out[..WINDOW + LEGACY_BLOCK], WINDOW, WINDOW)?;
        self.body = body;
        Ok(())
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || !self.advance()? {
            return Ok(0);
        }
        let taken = (self.filled - self.read).min(buf.len());
        buf[..taken].copy_from_slice(&self.out[self.read..self.read + taken]);
        self.read += taken;
        self.produced += taken as u64;
        Ok(taken)
    }
}
