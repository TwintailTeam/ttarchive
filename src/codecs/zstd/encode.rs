use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::codecs::zstd::entropy::Entropy;
use crate::codecs::zstd::matcher::{Matcher, Parsed};
use crate::utils::error::{Error, Result};
use crate::utils::xxhash::XxHash64;

pub(crate) const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

const BLOCK_MAX: usize = 128 * 1024;

const RAW_BLOCK: u32 = 0;
const RLE_BLOCK: u32 = 1;
const COMPRESSED_BLOCK: u32 = 2;

const WINDOW_LOG: u32 = 23;
pub const WINDOW_SIZE: usize = 1 << WINDOW_LOG;

const HELD_MAX: usize = 2 * WINDOW_SIZE + 2 * BLOCK_MAX;

pub(crate) const DEFAULT_DEPTH: usize = 32;

fn write_frame_header(out: &mut Vec<u8>, len: Option<u64>, checksum: bool) {
    out.extend_from_slice(&MAGIC);

    let Some(len) = len else {
        out.push(u8::from(checksum) << 2);
        out.push(((WINDOW_LOG - 10) << 3) as u8);
        return;
    };

    let single = len <= WINDOW_SIZE as u64;

    let (field, width) = if single {
        if len < 256 {
            (0u8, 1usize)
        } else if len < 65_536 + 256 {
            (1, 2)
        } else {
            (2, 4)
        }
    } else if len <= u32::MAX as u64 {
        (2, 4)
    } else {
        (3, 8)
    };

    let descriptor = (field << 6) | (u8::from(single) << 5) | (u8::from(checksum) << 2);
    out.push(descriptor);

    if !single {
        out.push(((WINDOW_LOG - 10) << 3) as u8);
    }

    let stored = if width == 2 { len - 256 } else { len };
    out.extend_from_slice(&stored.to_le_bytes()[..width]);
}

fn write_block_header(out: &mut Vec<u8>, kind: u32, size: usize, last: bool) {
    let value = u32::from(last) | (kind << 1) | ((size as u32) << 3);
    out.extend_from_slice(&value.to_le_bytes()[..3]);
}

fn rle_byte(block: &[u8]) -> Option<u8> {
    let first = *block.first()?;
    if block.iter().all(|&b| b == first) { Some(first) } else { None }
}

struct Blocks {
    matcher: Matcher,
    parsed: Parsed,
    entropy: Entropy,
}

impl Blocks {
    fn new(depth: usize, bytes: usize) -> Self { Blocks { matcher: Matcher::new(depth, bytes, WINDOW_LOG), parsed: Parsed::new(), entropy: Entropy::new() } }

    fn write(&mut self, buf: &[u8], start: usize, end: usize, max_distance: usize, last: bool, out: &mut Vec<u8>) {
        let block = &buf[start..end];

        if let Some(byte) = rle_byte(block) {
            write_block_header(out, RLE_BLOCK, block.len(), last);
            out.push(byte);
            return;
        }

        let repeats = self.parsed.repeats;
        self.parsed.clear();
        self.matcher.parse(buf, start, end, max_distance, &mut self.parsed);

        let mark = out.len();
        out.extend_from_slice(&[0; 3]);
        self.entropy.encode_block(&self.parsed.literals, &self.parsed.sequences, out);
        let size = out.len() - mark - 3;

        if size < block.len() {
            self.entropy.commit();
            let value = u32::from(last) | (COMPRESSED_BLOCK << 1) | ((size as u32) << 3);
            out[mark..mark + 3].copy_from_slice(&value.to_le_bytes()[..3]);
        } else {
            self.entropy.discard();
            self.parsed.repeats = repeats;
            out.truncate(mark);
            write_block_header(out, RAW_BLOCK, block.len(), last);
            out.extend_from_slice(block);
        }
    }
}

pub struct Writer<W: Write> {
    out: W,
    blocks: Blocks,
    held: Vec<u8>,
    done: usize,
    framed: Vec<u8>,
    digest: XxHash64,
    checksum: bool,
}

impl<W: Write> Writer<W> {
    pub fn new(out: W, checksum: bool, depth: usize) -> Result<Self> { Self::start(out, checksum, depth, None) }

    fn start(mut out: W, checksum: bool, depth: usize, len: Option<u64>) -> Result<Self> {
        let mut header = Vec::with_capacity(14);
        write_frame_header(&mut header, len, checksum);
        out.write_all(&header)?;

        Ok(Writer { out, blocks: Blocks::new(depth, usize::MAX), held: Vec::new(), done: 0, framed: Vec::with_capacity(BLOCK_MAX + 16), digest: XxHash64::new(0), checksum })
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<()> { self.push_unless(bytes, &NEVER) }

    fn push_unless(&mut self, bytes: &[u8], stop: &AtomicBool) -> Result<()> {
        self.digest.update(bytes);

        let mut rest = bytes;
        while !rest.is_empty() {
            let take = rest.len().min(HELD_MAX - self.held.len());
            self.reserve(take);
            self.held.extend_from_slice(&rest[..take]);
            rest = &rest[take..];

            while self.held.len() - self.done > BLOCK_MAX {
                if stop.load(Ordering::Relaxed) {
                    return Err(Error::Cancelled);
                }
                self.block(false)?;
            }

            if self.done >= 2 * WINDOW_SIZE {
                self.held.drain(..WINDOW_SIZE);
                self.done -= WINDOW_SIZE;
                self.blocks.matcher.slide(WINDOW_SIZE);
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        self.framed.clear();
        if self.done < self.held.len() {
            self.block(true)?;
            self.framed.clear();
        } else {
            write_block_header(&mut self.framed, RAW_BLOCK, 0, true);
        }

        if self.checksum {
            self.framed.extend_from_slice(&(self.digest.finish() as u32).to_le_bytes());
        }

        self.out.write_all(&self.framed)?;
        self.out.flush()?;
        Ok(self.out)
    }

    fn reserve(&mut self, more: usize) {
        let needed = self.held.len() + more;
        if needed > self.held.capacity() {
            let target = needed.next_power_of_two().clamp(BLOCK_MAX, HELD_MAX);
            self.held.reserve_exact(target - self.held.len());
        }
    }

    fn block(&mut self, last: bool) -> Result<()> {
        let end = (self.done + BLOCK_MAX).min(self.held.len());

        self.framed.clear();
        self.blocks.write(&self.held, self.done, end, WINDOW_SIZE, last, &mut self.framed);
        self.out.write_all(&self.framed)?;

        self.done = end;
        Ok(())
    }
}

pub fn compress(data: &[u8], checksum: bool) -> Result<Vec<u8>> { compress_at(data, checksum, DEFAULT_DEPTH) }

pub fn compress_at(data: &[u8], checksum: bool, depth: usize) -> Result<Vec<u8>> { compress_at_unless(data, checksum, depth, &NEVER) }

static NEVER: AtomicBool = AtomicBool::new(false);

pub(crate) fn compress_at_unless(data: &[u8], checksum: bool, depth: usize, stop: &AtomicBool) -> Result<Vec<u8>> {
    let out = Vec::with_capacity(data.len() / 3 + 64);

    if data.len() > WINDOW_SIZE {
        let mut writer = Writer::start(out, checksum, depth, Some(data.len() as u64))?;
        writer.push_unless(data, stop)?;
        return writer.finish();
    }

    let mut out = out;
    write_frame_header(&mut out, Some(data.len() as u64), checksum);

    if data.is_empty() {
        write_block_header(&mut out, RAW_BLOCK, 0, true);
    } else {
        let mut blocks = Blocks::new(depth, data.len());

        let mut at = 0usize;
        while at < data.len() {
            if stop.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let end = (at + BLOCK_MAX).min(data.len());
            blocks.write(data, at, end, data.len(), end == data.len(), &mut out);
            at = end;
        }
    }

    if checksum {
        let digest = XxHash64::hash(data) as u32;
        out.extend_from_slice(&digest.to_le_bytes());
    }

    Ok(out)
}
