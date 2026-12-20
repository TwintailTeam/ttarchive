pub mod encode;

use std::io::Read;

use crate::codecs::bcj;
use crate::codecs::lzma::lzma2::{Lzma2Decoder, dictionary_size};
use crate::crypto::sha256::Sha256;
use crate::utils::crc32::Crc32;
use crate::utils::crc64::Crc64;
use crate::utils::error::{Error, Result, Unsupported};

const MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];
const FOOTER_MAGIC: [u8; 2] = *b"YZ";

const MAX_FILTERS: usize = 4;

const FILTER_CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    None,
    Crc32,
    Crc64,
    Sha256,
}

impl Check {
    fn from_id(id: u8) -> Result<Self> {
        match id {
            0x00 => Ok(Check::None),
            0x01 => Ok(Check::Crc32),
            0x04 => Ok(Check::Crc64),
            0x0A => Ok(Check::Sha256),
            other => Err(Error::Unsupported(Unsupported::Other(match other {
                0x02 | 0x03 => "an xz stream using a reserved CRC-32 check variant",
                0x05 | 0x06 => "an xz stream using a reserved CRC-64 check variant",
                _ => "an xz stream using an unassigned integrity check",
            }))),
        }
    }

    fn len(self) -> usize {
        match self {
            Check::None => 0,
            Check::Crc32 => 4,
            Check::Crc64 => 8,
            Check::Sha256 => 32,
        }
    }
}

enum Checker {
    None,
    Crc32(Crc32),
    Crc64(Crc64),
    Sha256(Box<Sha256>),
}

impl Checker {
    fn new(check: Check) -> Self {
        match check {
            Check::None => Checker::None,
            Check::Crc32 => Checker::Crc32(Crc32::new()),
            Check::Crc64 => Checker::Crc64(Crc64::new()),
            Check::Sha256 => Checker::Sha256(Box::default()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Checker::None => {}
            Checker::Crc32(c) => c.update(data),
            Checker::Crc64(c) => c.update(data),
            Checker::Sha256(h) => h.update(data),
        }
    }

    fn verify(self, stored: &[u8]) -> Result<()> {
        let computed = match self {
            Checker::None => return Ok(()),
            Checker::Crc32(c) => c.finish().to_le_bytes().to_vec(),
            Checker::Crc64(c) => c.finish().to_le_bytes().to_vec(),
            Checker::Sha256(h) => h.finish().to_vec(),
        };
        if computed != stored {
            return Err(Error::malformed("xz block failed its integrity check; the compressed data was altered"));
        }
        Ok(())
    }
}

fn varint(input: &mut impl Read) -> Result<u64> {
    let mut value = 0u64;
    for shift in 0..9 {
        let mut b = [0u8; 1];
        input.read_exact(&mut b).map_err(|_| Error::malformed("xz multibyte integer runs past the end of the stream"))?;
        value |= ((b[0] & 0x7f) as u64) << (shift * 7);
        if b[0] & 0x80 == 0 {
            if b[0] == 0 && shift != 0 {
                return Err(Error::malformed("xz multibyte integer has a redundant trailing zero"));
            }
            return Ok(value);
        }
    }
    Err(Error::malformed("xz multibyte integer is longer than nine bytes"))
}

fn varint_slice(input: &mut &[u8]) -> Result<u64> {
    let mut cursor = *input;
    let before = cursor.len();
    let value = varint(&mut cursor)?;
    *input = &input[before - cursor.len()..];
    Ok(value)
}

/// Decode every stream in `data`.
///
/// `size_hint` sizes the first allocation only; pass zero when the decoded
/// size is unknown. This is [`Reader`] run to its end, so the two accept and
/// refuse the same streams.
pub fn decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Reader::new(data, 0).read_to_end(&mut out)?;
    Ok(out)
}

struct BlockHeader {
    compressed_size: Option<u64>,
    uncompressed_size: Option<u64>,
    filters: Vec<(u64, Vec<u8>)>,
}

impl BlockHeader {
    fn parse(mut body: &[u8]) -> Result<Self> {
        let flags = body.first().copied().ok_or_else(|| Error::malformed("xz block header is empty"))?;
        body = &body[1..];

        if flags & 0x3C != 0 {
            return Err(Error::malformed("xz block flags use reserved bits"));
        }
        let filter_count = (flags & 0x03) as usize + 1;

        let compressed_size = if flags & 0x40 != 0 { Some(varint_slice(&mut body)?) } else { None };
        let uncompressed_size = if flags & 0x80 != 0 { Some(varint_slice(&mut body)?) } else { None };

        if filter_count > MAX_FILTERS {
            return Err(Error::malformed("xz block declares too many filters"));
        }

        let mut filters = Vec::with_capacity(filter_count);
        for _ in 0..filter_count {
            let id = varint_slice(&mut body)?;
            let props_len = varint_slice(&mut body)? as usize;
            if props_len > body.len() {
                return Err(Error::malformed("xz filter properties run past the header"));
            }
            let (props, rest) = body.split_at(props_len);
            filters.push((id, props.to_vec()));
            body = rest;
        }

        if body.iter().any(|&b| b != 0) {
            return Err(Error::malformed("xz block header padding is not zero"));
        }

        Ok(BlockHeader { compressed_size, uncompressed_size, filters })
    }
}

struct Counting<R> {
    inner: R,
    count: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

/// Fills as much of `buf` as the input still holds, and says how much that
/// was.
fn read_some<R: Read>(input: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::from(e)),
        }
    }
    Ok(filled)
}

fn read_exact_or_none<R: Read>(input: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::from(e)),
        }
    }

    if filled == 0 {
        return Ok(false);
    }
    if filled < buf.len() {
        return Err(Error::malformed("xz stream ends mid-field"));
    }
    Ok(true)
}

fn read_varint<R: Read>(input: &mut R) -> Result<(u64, usize)> {
    let mut value = 0u64;
    for index in 0..9 {
        let mut byte = [0u8; 1];
        if !read_exact_or_none(input, &mut byte)? {
            return Err(Error::malformed("xz multibyte integer is truncated"));
        }
        value |= ((byte[0] & 0x7f) as u64) << (index * 7);
        if byte[0] & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }
    Err(Error::malformed("xz multibyte integer is longer than nine bytes"))
}

/// One filter to undo on the way out of a block, and the bytes it could not
/// yet settle: a branch filter needs to see a whole instruction before it can
/// convert it.
struct Undo {
    converter: bcj::Converter,
    pending: Vec<u8>,
}

struct Block<R> {
    lzma: Lzma2Decoder<Counting<R>>,
    undo: Vec<Undo>,
    ready: Vec<u8>,
    at: usize,
    drained: bool,
}

impl<R: Read> Block<R> {
    fn open(inner: R, header: &BlockHeader) -> Result<Self> {
        let (id, props) = header.filters.last().ok_or_else(|| Error::malformed("xz block declares no filters"))?;
        if *id != bcj::LZMA2 {
            return Err(Error::Unsupported(Unsupported::Other("an xz block whose final filter is not LZMA2")));
        }
        let dict = dictionary_size(*props.first().ok_or_else(|| Error::malformed("xz LZMA2 filter carries no properties"))?)?;

        let mut undo = Vec::with_capacity(header.filters.len() - 1);
        for (id, props) in header.filters[..header.filters.len() - 1].iter().rev() {
            if *id == bcj::LZMA2 {
                return Err(Error::malformed("xz block places LZMA2 before the end of its filter chain"));
            }
            undo.push(Undo { converter: bcj::Converter::decode(*id, props)?, pending: Vec::new() });
        }

        Ok(Block { lzma: Lzma2Decoder::new(Counting { inner, count: 0 }, dict), undo, ready: Vec::new(), at: 0, drained: false })
    }

    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.undo.is_empty() {
            return self.lzma.read(buf);
        }

        while self.at == self.ready.len() {
            if self.drained {
                return Ok(0);
            }
            self.fill()?;
        }

        let take = (self.ready.len() - self.at).min(buf.len());
        buf[..take].copy_from_slice(&self.ready[self.at..self.at + take]);
        self.at += take;
        Ok(take)
    }

    fn fill(&mut self) -> std::io::Result<()> {
        self.ready.clear();
        self.ready.resize(FILTER_CHUNK, 0);
        self.at = 0;

        let mut got = 0usize;
        while got < FILTER_CHUNK {
            match self.lzma.read(&mut self.ready[got..])? {
                0 => {
                    self.drained = true;
                    break;
                }
                n => got += n,
            }
        }
        self.ready.truncate(got);

        for stage in &mut self.undo {
            stage.pending.extend_from_slice(&self.ready);
            let settled = stage.converter.convert(&mut stage.pending, self.drained)?;

            self.ready.clear();
            self.ready.extend_from_slice(&stage.pending[..settled]);
            stage.pending.drain(..settled);
        }
        Ok(())
    }

    fn into_inner(self) -> Counting<R> { self.lzma.into_inner() }
}

enum Stage<R> {
    Header(Option<R>),
    Between(Option<R>),
    Block(Box<Block<R>>),
    Done,
    Failed,
}

pub struct Reader<R> {
    stage: Stage<R>,
    check: Check,
    flags: [u8; 2],
    checker: Checker,
    produced: u64,
    declared: Option<u64>,
    packed: Option<u64>,
    streams: u64,
}

impl<R: Read> Reader<R> {
    pub fn new(inner: R, _size_hint: u64) -> Self { Reader { stage: Stage::Header(Some(inner)), check: Check::None, flags: [0; 2], checker: Checker::None, produced: 0, declared: None, packed: None, streams: 0 } }

    fn read_stream_header(&mut self, mut inner: R) -> Result<()> {
        let mut header = [0u8; 12];
        let mut held = 0usize;

        while self.streams > 0 {
            held = read_some(&mut inner, &mut header[..4])?;
            if held == 0 {
                self.stage = Stage::Done;
                return Ok(());
            }
            if header[..held].iter().any(|&b| b != 0) {
                break;
            }
            if held < 4 {
                return Err(Error::malformed("xz stream padding is not a multiple of four bytes"));
            }
        }

        if read_some(&mut inner, &mut header[held..])? < header.len() - held {
            return Err(Error::malformed("xz stream is too short to hold its header"));
        }
        self.streams += 1;

        if header[..6] != MAGIC {
            return Err(Error::malformed("not an xz stream: wrong magic bytes"));
        }
        if header[6] != 0 || header[7] & 0xf0 != 0 {
            return Err(Error::malformed("xz stream flags use reserved bits"));
        }
        let stored = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        if crate::utils::crc32::checksum(&header[6..8]) != stored {
            return Err(Error::malformed("xz stream header checksum does not match its flags"));
        }

        self.check = Check::from_id(header[7] & 0x0f)?;
        self.flags = [header[6], header[7]];
        self.stage = Stage::Between(Some(inner));
        Ok(())
    }

    fn start_block(&mut self, mut inner: R) -> Result<()> {
        let mut first = [0u8; 1];
        if !read_exact_or_none(&mut inner, &mut first)? {
            return Err(Error::malformed("xz stream ends before its index"));
        }

        if first[0] == 0 {
            return self.finish_stream(inner);
        }

        let header_len = (first[0] as usize + 1) * 4;
        let mut header = vec![0u8; header_len];
        header[0] = first[0];
        if !read_exact_or_none(&mut inner, &mut header[1..])? {
            return Err(Error::malformed("xz block header runs past the end of the stream"));
        }

        let stored = u32::from_le_bytes(header[header_len - 4..].try_into().expect("four trailing bytes"));
        if crate::utils::crc32::checksum(&header[..header_len - 4]) != stored {
            return Err(Error::malformed("xz block header checksum does not match"));
        }

        let block = BlockHeader::parse(&header[1..header_len - 4])?;
        let opened = Block::open(inner, &block)?;

        self.checker = Checker::new(self.check);
        self.produced = 0;
        self.declared = block.uncompressed_size;
        self.packed = block.compressed_size;
        self.stage = Stage::Block(Box::new(opened));
        Ok(())
    }

    fn finish_block(&mut self, block: Block<R>) -> Result<()> {
        if let Some(want) = self.declared
            && self.produced != want
        {
            return Err(Error::malformed(format!("xz block produced {} bytes, not the {want} its header declared", self.produced)));
        }

        let Counting { mut inner, count } = block.into_inner();
        if let Some(want) = self.packed
            && count != want
        {
            return Err(Error::malformed(format!("xz block holds {count} compressed bytes, not the {want} its header declared")));
        }

        let padding = (4 - (count % 4) as usize) % 4;
        let mut tail = vec![0u8; padding + self.check.len()];
        if !tail.is_empty() && !read_exact_or_none(&mut inner, &mut tail)? {
            return Err(Error::malformed("xz block ends before its integrity check"));
        }
        if tail[..padding].iter().any(|&b| b != 0) {
            return Err(Error::malformed("xz block padding is not zero"));
        }

        let checker = std::mem::replace(&mut self.checker, Checker::None);
        checker.verify(&tail[padding..])?;

        self.stage = Stage::Between(Some(inner));
        Ok(())
    }

    fn finish_stream(&mut self, mut inner: R) -> Result<()> {
        let (records, mut consumed) = read_varint(&mut inner)?;
        consumed += 1;

        for _ in 0..records {
            consumed += read_varint(&mut inner)?.1;
            consumed += read_varint(&mut inner)?.1;
        }

        let padding = (4 - (consumed % 4)) % 4;
        let mut tail = vec![0u8; padding + 4 + 12];
        if !read_exact_or_none(&mut inner, &mut tail)? {
            return Err(Error::malformed("xz stream ends before its footer"));
        }

        let footer = &tail[padding + 4..];
        if footer[10..12] != FOOTER_MAGIC {
            return Err(Error::malformed("xz stream footer has the wrong magic bytes"));
        }
        let stored = u32::from_le_bytes(footer[..4].try_into().expect("four bytes"));
        if crate::utils::crc32::checksum(&footer[4..10]) != stored {
            return Err(Error::malformed("xz stream footer checksum does not match"));
        }
        if footer[8..10] != self.flags {
            return Err(Error::malformed("xz stream footer flags disagree with the header; the stream was spliced"));
        }

        self.stage = Stage::Header(Some(inner));
        Ok(())
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let result = self.advance(buf);
        if result.is_err() {
            self.stage = Stage::Failed;
        }
        result
    }
}

impl<R: Read> Reader<R> {
    fn advance(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match &mut self.stage {
                Stage::Done => return Ok(0),
                Stage::Failed => return Err(Error::malformed("the xz stream already failed and cannot be read further").into()),

                Stage::Header(slot) => {
                    let inner = slot.take().expect("a stream awaiting its header has its reader");
                    self.read_stream_header(inner)?;
                }

                Stage::Between(slot) => {
                    let inner = slot.take().expect("a stream between blocks has its reader");
                    self.start_block(inner)?;
                }

                Stage::Block(block) => {
                    let n = block.read(buf)?;
                    if n > 0 {
                        self.checker.update(&buf[..n]);
                        self.produced += n as u64;
                        return Ok(n);
                    }

                    let Stage::Block(block) = std::mem::replace(&mut self.stage, Stage::Done) else { unreachable!("the stage was just matched as a block") };
                    self.finish_block(*block)?;
                }
            }
        }
    }
}

pub struct SliceReader<R> {
    inner: Option<R>,
    out: Vec<u8>,
    read: usize,
    size_hint: usize,
}

impl<R: Read> SliceReader<R> {
    pub fn new(inner: R, size_hint: u64) -> Self { SliceReader { inner: Some(inner), out: Vec::new(), read: 0, size_hint: crate::utils::limits::prealloc(size_hint) } }
}

impl<R: Read> Read for SliceReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(mut inner) = self.inner.take() {
            let mut raw = Vec::new();
            inner.read_to_end(&mut raw)?;
            self.out = decompress(&raw, self.size_hint)?;
        }

        let n = (self.out.len() - self.read).min(buf.len());
        buf[..n].copy_from_slice(&self.out[self.read..self.read + n]);
        self.read += n;
        Ok(n)
    }
}
