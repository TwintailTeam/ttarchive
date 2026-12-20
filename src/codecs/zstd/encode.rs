use std::io::Write;

use crate::codecs::sliding::{Feed, Sliding};
use crate::codecs::zstd::entropy::{Entropy, Seq};
use crate::utils::error::Result;
use crate::utils::xxhash::XxHash64;

pub const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

const BLOCK_MAX: usize = 128 * 1024;

const RAW_BLOCK: u32 = 0;
const RLE_BLOCK: u32 = 1;
const COMPRESSED_BLOCK: u32 = 2;

const WINDOW_LOG: u32 = 23;
pub const WINDOW_SIZE: usize = 1 << WINDOW_LOG;

const MIN_MATCH: usize = 3;
const SKIP_SHIFT: u32 = 6;
const HASH_LOG: u32 = 17;
const NO_POSITION: u32 = u32::MAX;

pub const DEFAULT_DEPTH: usize = 32;

fn write_frame_header(out: &mut Vec<u8>, len: u64, checksum: bool) {
    out.extend_from_slice(&MAGIC);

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

struct Finder {
    head: Vec<u32>,
    chain: Vec<u32>,
    mask: usize,
    depth: usize,
}

impl Finder {
    fn new(len: usize, depth: usize) -> Self {
        let wanted = len.clamp(1, WINDOW_SIZE);
        let span = 1usize << (usize::BITS - 1 - wanted.leading_zeros());
        Finder { head: vec![NO_POSITION; 1 << HASH_LOG], chain: vec![NO_POSITION; span], mask: span - 1, depth: depth.max(1) }
    }

    fn hash(feed: &Feed, at: usize) -> usize {
        let value = u32::from(feed.get(at)) | (u32::from(feed.get(at + 1)) << 8) | (u32::from(feed.get(at + 2)) << 16);
        (value.wrapping_mul(2_654_435_761) >> (32 - HASH_LOG)) as usize
    }

    fn insert(&mut self, feed: &Feed, at: usize) {
        if at + MIN_MATCH > feed.end() {
            return;
        }
        let slot = Self::hash(feed, at);
        self.chain[at & self.mask] = self.head[slot];
        self.head[slot] = at as u32;
    }

    fn find(&self, feed: &Feed, at: usize, max_len: usize) -> Option<(usize, usize)> {
        if max_len < MIN_MATCH || at + MIN_MATCH > feed.end() {
            return None;
        }

        let earliest = at.saturating_sub(WINDOW_SIZE.min(self.chain.len())).max(feed.base());
        let mut candidate = self.head[Self::hash(feed, at)];
        let mut tries = self.depth;
        let mut best = (0usize, 0usize);

        while candidate != NO_POSITION && tries > 0 {
            let position = candidate as usize;
            if position < earliest {
                break;
            }
            tries -= 1;

            if feed.get(position + best.0) == feed.get(at + best.0) {
                let mut length = 0usize;
                while length < max_len && feed.get(position + length) == feed.get(at + length) {
                    length += 1;
                }
                if length > best.0 {
                    best = (length, at - position);
                    if length == max_len {
                        break;
                    }
                }
            }

            candidate = self.chain[position & self.mask];
        }

        if best.0 >= MIN_MATCH { Some(best) } else { None }
    }
}

fn worth_coding(length: usize, distance: usize) -> bool {
    match length {
        3 => distance < 1024,
        4 => distance < 65_536,
        _ => true,
    }
}

fn tokenise(feed: &Feed, start: usize, finder: &mut Finder, literals: &mut Vec<u8>, sequences: &mut Vec<Seq>) -> usize {
    literals.clear();
    sequences.clear();

    let mut at = start;
    let mut pending = 0u32;
    let mut barren = 0usize;

    while at < feed.end() && at - start < BLOCK_MAX {
        let room = BLOCK_MAX - (at - start);
        let max_len = room.min(feed.end() - at);

        match finder.find(feed, at, max_len).filter(|&(length, distance)| worth_coding(length, distance)) {
            Some((length, distance)) => {
                sequences.push(Seq { lit_len: pending, match_len: length as u32, offset: distance as u32 + 3 });
                pending = 0;

                for step in 0..length {
                    finder.insert(feed, at + step);
                }
                at += length;
                barren = 0;
            }
            None => {
                let step = 1 + (barren >> SKIP_SHIFT);
                for offset in 0..step.min(feed.end() - at).min(BLOCK_MAX - (at - start)) {
                    literals.push(feed.get(at + offset));
                    pending += 1;
                    finder.insert(feed, at + offset);
                }
                at += step.min(feed.end() - at).min(BLOCK_MAX - (at - start)).max(1);
                barren += 1;
            }
        }
    }

    at
}

pub struct Writer<W: Write> {
    out: W,
    entropy: Entropy,
    finder: Finder,
    window: Sliding,
    literals: Vec<u8>,
    sequences: Vec<Seq>,
    digest: XxHash64,
    at: usize,
    checksum: bool,
}

impl<W: Write> Writer<W> {
    pub fn new(mut out: W, checksum: bool, depth: usize) -> Result<Self> {
        let mut header = Vec::with_capacity(8);
        header.extend_from_slice(&MAGIC);
        header.push(u8::from(checksum) << 2);
        header.push(((WINDOW_LOG - 10) << 3) as u8);
        out.write_all(&header)?;

        Ok(Writer { out, entropy: Entropy::new(), finder: Finder::new(usize::MAX, depth), window: Sliding::new(WINDOW_SIZE + BLOCK_MAX), literals: Vec::with_capacity(BLOCK_MAX), sequences: Vec::new(), digest: XxHash64::new(0), at: 0, checksum })
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        self.digest.update(bytes);
        self.window.push(bytes);

        while self.window.end() - self.at >= BLOCK_MAX + MIN_MATCH {
            self.block()?;
        }

        self.window.retain(self.at, WINDOW_SIZE + MIN_MATCH);
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        while self.at < self.window.end() {
            self.block()?;
        }

        let mut tail = Vec::with_capacity(8);
        write_block_header(&mut tail, RAW_BLOCK, 0, true);
        if self.checksum {
            tail.extend_from_slice(&(self.digest.finish() as u32).to_le_bytes());
        }

        self.out.write_all(&tail)?;
        self.out.flush()?;
        Ok(self.out)
    }

    fn block(&mut self) -> Result<()> {
        let Writer { out, entropy, finder, window, literals, sequences, at, .. } = self;

        let feed = window.feed();
        let end = tokenise(&feed, *at, finder, literals, sequences);
        let block = feed.slice(*at, end);

        let mut framed = Vec::with_capacity(block.len() + 16);
        match rle_byte(block) {
            Some(byte) => {
                write_block_header(&mut framed, RLE_BLOCK, block.len(), false);
                framed.push(byte);
            }
            None => {
                let mut body = Vec::with_capacity(block.len() / 2 + 64);
                entropy.encode_block(literals, sequences, &mut body);

                if body.len() < block.len() {
                    entropy.commit();
                    write_block_header(&mut framed, COMPRESSED_BLOCK, body.len(), false);
                    framed.extend_from_slice(&body);
                } else {
                    entropy.discard();
                    write_block_header(&mut framed, RAW_BLOCK, block.len(), false);
                    framed.extend_from_slice(block);
                }
            }
        }

        out.write_all(&framed)?;
        *at = end;
        Ok(())
    }
}

pub fn compress(data: &[u8], checksum: bool) -> Result<Vec<u8>> { compress_at(data, checksum, DEFAULT_DEPTH) }

pub fn compress_at(data: &[u8], checksum: bool, depth: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 3 + 64);
    write_frame_header(&mut out, data.len() as u64, checksum);

    if data.is_empty() {
        write_block_header(&mut out, RAW_BLOCK, 0, true);
    } else {
        let mut entropy = Entropy::new();
        let mut finder = Finder::new(data.len(), depth);
        let mut literals = Vec::with_capacity(BLOCK_MAX);
        let mut sequences = Vec::new();
        let feed = Feed::whole(data);

        let mut at = 0usize;
        while at < data.len() {
            let end = tokenise(&feed, at, &mut finder, &mut literals, &mut sequences);
            let block = &data[at..end];
            let last = end == data.len();

            match rle_byte(block) {
                Some(byte) => {
                    write_block_header(&mut out, RLE_BLOCK, block.len(), last);
                    out.push(byte);
                }
                None => {
                    let mut body = Vec::with_capacity(block.len() / 2 + 64);
                    entropy.encode_block(&literals, &sequences, &mut body);

                    if body.len() < block.len() {
                        entropy.commit();
                        write_block_header(&mut out, COMPRESSED_BLOCK, body.len(), last);
                        out.extend_from_slice(&body);
                    } else {
                        entropy.discard();
                        write_block_header(&mut out, RAW_BLOCK, block.len(), last);
                        out.extend_from_slice(block);
                    }
                }
            }

            at = end;
        }
    }

    if checksum {
        let digest = XxHash64::hash(data) as u32;
        out.extend_from_slice(&digest.to_le_bytes());
    }

    Ok(out)
}
