use std::io::Write;
use std::sync::atomic::AtomicBool;

use crate::codecs::lz4::block::{self, NEVER, WINDOW};
use crate::codecs::lz4::{BlockSize, LEGACY_BLOCK, LEGACY_MAGIC, MAGIC as MAGIC_NUMBER, SKIPPABLE_MAGIC_LOW, STORED};
use crate::utils::error::{Error, Result};
use crate::utils::xxhash::XxHash32;

const MAGIC: [u8; 4] = MAGIC_NUMBER.to_le_bytes();

const DEFAULT_DEPTH: usize = 8;

#[derive(Debug, Clone)]
pub struct Settings {
    pub block_size: BlockSize,
    pub linked: bool,
    pub block_checksum: bool,
    pub content_checksum: bool,
    pub content_size: Option<u64>,
    pub dictionary: Vec<u8>,
    pub dictionary_id: Option<u32>,
    pub depth: usize,
}

impl Default for Settings {
    fn default() -> Self { Settings { block_size: BlockSize::default(), linked: false, block_checksum: false, content_checksum: true, content_size: None, dictionary: Vec::new(), dictionary_id: None, depth: DEFAULT_DEPTH } }
}

impl Settings {
    pub(crate) fn header(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(19);
        out.extend_from_slice(&MAGIC);
        out.push(0x40 | (u8::from(!self.linked) << 5) | (u8::from(self.block_checksum) << 4) | (u8::from(self.content_size.is_some()) << 3) | (u8::from(self.content_checksum) << 2) | u8::from(self.dictionary_id.is_some()));
        out.push(self.block_size.code() << 4);
        if let Some(size) = self.content_size {
            out.extend_from_slice(&size.to_le_bytes());
        }
        if let Some(id) = self.dictionary_id {
            out.extend_from_slice(&id.to_le_bytes());
        }
        out.push((XxHash32::hash(&out[MAGIC.len()..]) >> 8) as u8);
        out
    }
}

pub(crate) fn pack_block(buf: &[u8], start: usize, depth: usize, checksum: bool, stop: &AtomicBool, out: &mut Vec<u8>) -> Result<()> {
    let mark = out.len();
    out.extend_from_slice(&[0; 4]);
    block::encode(buf, start, depth, stop, out)?;

    let plain = &buf[start..];
    let mut word = (out.len() - mark - 4) as u32;
    if word as usize >= plain.len() {
        out.truncate(mark + 4);
        out.extend_from_slice(plain);
        word = plain.len() as u32 | STORED;
    }
    out[mark..mark + 4].copy_from_slice(&word.to_le_bytes());

    if checksum {
        let digest = XxHash32::hash(&out[mark + 4..]);
        out.extend_from_slice(&digest.to_le_bytes());
    }
    Ok(())
}

pub(crate) fn footer(digest: Option<&XxHash32>) -> Vec<u8> {
    let mut out = vec![0u8; 4];
    if let Some(digest) = digest {
        out.extend_from_slice(&digest.finish().to_le_bytes());
    }
    out
}

pub struct Writer<W: Write> {
    out: W,
    settings: Settings,
    held: Vec<u8>,
    known: usize,
    framed: Vec<u8>,
    digest: XxHash32,
    total: u64,
}

impl<W: Write> Writer<W> {
    pub fn new(out: W, checksum: bool, depth: usize) -> Result<Self> { Self::with(out, Settings { content_checksum: checksum, depth, ..Settings::default() }) }

    pub fn with(mut out: W, mut settings: Settings) -> Result<Self> {
        out.write_all(&settings.header())?;
        let held = block::tail(&std::mem::take(&mut settings.dictionary)).to_vec();
        Ok(Writer { out, settings, known: held.len(), held, framed: Vec::new(), digest: XxHash32::new(0), total: 0 })
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        if self.settings.content_checksum {
            self.digest.update(bytes);
        }
        self.total += bytes.len() as u64;

        let most = self.settings.block_size.bytes();
        let mut rest = bytes;
        while !rest.is_empty() {
            if self.held.len() - self.known == most {
                self.block()?;
            }
            let take = rest.len().min(most + self.known - self.held.len());
            self.held.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
        Ok(())
    }

    fn block(&mut self) -> Result<()> {
        self.framed.clear();
        pack_block(&self.held, self.known, self.settings.depth, self.settings.block_checksum, &NEVER, &mut self.framed)?;
        self.out.write_all(&self.framed)?;

        if self.settings.linked {
            self.known = self.held.len().min(WINDOW);
            self.held.drain(..self.held.len() - self.known);
        } else {
            self.held.truncate(self.known);
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        if let Some(size) = self.settings.content_size
            && size != self.total
        {
            return Err(Error::malformed(format!("lz4 frame was given {} bytes, not the {size} its header declares", self.total)));
        }
        if self.held.len() > self.known {
            self.block()?;
        }
        self.out.write_all(&footer(self.settings.content_checksum.then_some(&self.digest)))?;
        self.out.flush()?;
        Ok(self.out)
    }
}

pub fn compress(data: &[u8], checksum: bool) -> Result<Vec<u8>> { compress_at(data, checksum, DEFAULT_DEPTH) }

pub fn compress_at(data: &[u8], checksum: bool, depth: usize) -> Result<Vec<u8>> {
    let block_size = BlockSize::ALL.into_iter().find(|size| size.bytes() >= data.len()).unwrap_or_default();
    compress_with(data, Settings { block_size, content_checksum: checksum, content_size: Some(data.len() as u64), depth, ..Settings::default() })
}

pub fn compress_with(data: &[u8], settings: Settings) -> Result<Vec<u8>> {
    let mut writer = Writer::with(Vec::with_capacity(data.len() / 2 + 64), settings)?;
    writer.push(data)?;
    writer.finish()
}

pub fn compress_legacy(data: &[u8], depth: usize) -> Result<Vec<u8>> {
    let mut out = LEGACY_MAGIC.to_le_bytes().to_vec();
    for plain in data.chunks(LEGACY_BLOCK) {
        let mark = out.len();
        out.extend_from_slice(&[0; 4]);
        block::encode(plain, 0, depth, &NEVER, &mut out)?;
        let size = (out.len() - mark - 4) as u32;
        out[mark..mark + 4].copy_from_slice(&size.to_le_bytes());
    }
    Ok(out)
}

pub fn skippable_frame(kind: u8, data: &[u8]) -> Result<Vec<u8>> {
    let size = u32::try_from(data.len()).map_err(|_| Error::malformed("a skippable frame holds at most 4 GiB"))?;
    if kind > 15 {
        return Err(Error::malformed(format!("skippable frames are numbered 0 to 15, not {kind}")));
    }
    let mut out = Vec::with_capacity(data.len() + 8);
    out.extend_from_slice(&(SKIPPABLE_MAGIC_LOW + kind as u32).to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(data);
    Ok(out)
}
