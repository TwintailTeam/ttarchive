pub mod bits;
pub mod encode;
pub(crate) mod entropy;
pub mod fse;
pub(crate) mod huffman;
pub(crate) mod matcher;
pub(crate) mod sequences;

use std::io::Read;

use crate::codecs::lzma::window::Window;
use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::xxhash::XxHash64;

const MAGIC: u32 = 0xFD2F_B528;
const SKIPPABLE_MAGIC_LOW: u32 = 0x184D_2A50;
const SKIPPABLE_MAGIC_HIGH: u32 = 0x184D_2A5F;

const MAX_WINDOW: u64 = 1 << 31;
const MAX_BLOCK: usize = 128 * 1024;

const MIN_FOUR_STREAM_LITERALS: usize = 6;

struct FrameHeader {
    window_size: u64,
    content_size: Option<u64>,
    has_checksum: bool,
}

impl FrameHeader {
    fn length_of(descriptor: u8) -> usize {
        let content_size_flag = descriptor >> 6;
        let single_segment = descriptor & 0x20 != 0;

        let dictionary_bytes = match descriptor & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };

        let content_bytes = match content_size_flag {
            0 if single_segment => 1,
            0 => 0,
            1 => 2,
            2 => 4,
            _ => 8,
        };

        1 + usize::from(!single_segment) + dictionary_bytes + content_bytes
    }

    fn parse(data: &[u8]) -> Result<Self> {
        let descriptor = *data.first().ok_or_else(|| Error::malformed("zstd frame header is empty"))?;

        let content_size_flag = descriptor >> 6;
        let single_segment = descriptor & 0x20 != 0;
        let has_checksum = descriptor & 0x04 != 0;
        let dictionary_flag = descriptor & 0x03;

        if descriptor & 0x08 != 0 {
            return Err(Error::malformed("zstd frame header uses a reserved bit"));
        }

        let mut offset = 1usize;

        let window_size = if single_segment {
            0
        } else {
            let byte = *data.get(offset).ok_or_else(|| Error::malformed("zstd frame header is truncated"))?;
            offset += 1;
            let exponent = (byte >> 3) as u64;
            let mantissa = (byte & 0x07) as u64;
            let base = 1u64 << (10 + exponent);
            base + (base / 8) * mantissa
        };

        let dictionary_bytes = match dictionary_flag {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        if dictionary_bytes > 0 {
            let present = data.get(offset..offset + dictionary_bytes).ok_or_else(|| Error::malformed("zstd frame header is truncated"))?;
            if present.iter().any(|&b| b != 0) {
                return Err(Error::Unsupported(Unsupported::Other("a zstd frame that requires an external dictionary")));
            }
            offset += dictionary_bytes;
        }

        let content_bytes = match content_size_flag {
            0 if single_segment => 1,
            0 => 0,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let content_size = if content_bytes == 0 {
            None
        } else {
            let field = data.get(offset..offset + content_bytes).ok_or_else(|| Error::malformed("zstd frame header is truncated"))?;
            let mut value = 0u64;
            for (i, &byte) in field.iter().enumerate() {
                value |= (byte as u64) << (8 * i);
            }
            Some(if content_bytes == 2 { value + 256 } else { value })
        };

        let window_size = if single_segment { content_size.unwrap_or(0) } else { window_size };
        if window_size > MAX_WINDOW {
            return Err(Error::malformed(format!("zstd frame declares a {window_size} byte window")));
        }

        Ok(FrameHeader { window_size, content_size, has_checksum })
    }
}

#[derive(Default)]
struct Frame {
    literals: Option<huffman::Table>,
    tables: sequences::Tables,
    repeats: [u32; 3],
}

pub fn decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Reader::new(data, size_hint as u64).read_to_end(&mut out)?;
    Ok(out)
}

/// Decode `data`, refusing any frame that declares a window larger than
/// `window`.
///
/// The same as [`decompress`] otherwise. See [`Reader::limit_window`] for what
/// the limit covers.
pub fn decompress_within(data: &[u8], size_hint: usize, window: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Reader::new(data, size_hint as u64).limit_window(window).read_to_end(&mut out)?;
    Ok(out)
}

/// Decode `input` into `output`, returning how many bytes were written.
///
/// Every frame in the stream is decoded. Memory use is bounded by the window
/// the frames declare, which [`Reader::limit_window`] caps.
pub fn decompress_to<R: Read, W: std::io::Write>(input: R, output: &mut W) -> Result<u64> { Reader::new(input, 0).drain_to(output) }

/// Decode the whole stream into `output`, refusing any frame that declares a
/// window larger than `window`.
///
/// The same as [`decompress_to`] otherwise. Use a [`Reader`] with
/// [`Reader::drain_to`] to set anything beyond the limit.
pub fn decompress_to_within<R: Read, W: std::io::Write>(input: R, output: &mut W, window: u64) -> Result<u64> { Reader::new(input, 0).limit_window(window).drain_to(output) }

struct Open {
    window_size: u64,
    content_size: Option<u64>,
    has_checksum: bool,
    start: u64,
    hashed: u64,
    digest: XxHash64,
    frame: Frame,
}

pub struct Reader<R> {
    inner: R,
    window: Window,
    open: Option<Open>,
    finished: bool,
    allowed_window: u64,
    scratch: Vec<u8>,
    produced: u64,
}

impl<R: Read> Reader<R> {
    pub fn new(inner: R, size_hint: u64) -> Self {
        let mut window = Window::new(1 << 20);
        window.reserve(crate::utils::limits::prealloc(size_hint));

        Reader { inner, window, open: None, finished: false, allowed_window: MAX_WINDOW, scratch: Vec::new(), produced: 0 }
    }

    /// Refuse any frame that declares a window larger than `bytes`.
    ///
    /// A frame header declares the window its matches reach back over, and the
    /// decoder has to hold that much. The default ceiling is the 2 GiB the
    /// format permits.
    pub fn limit_window(mut self, bytes: u64) -> Self {
        self.allowed_window = bytes.min(MAX_WINDOW);
        self
    }

    /// How many bytes this reader has produced so far.
    pub fn produced(&self) -> u64 { self.produced }

    /// Decode the rest of the stream into `output`, returning how many bytes
    /// were written.
    ///
    /// A window limit set by [`Reader::limit_window`] still applies.
    pub fn drain_to<W: std::io::Write>(&mut self, output: &mut W) -> Result<u64> {
        let mut buffer = vec![0u8; crate::utils::io::COPY_BUF];
        let start = self.produced;

        loop {
            let read = self.read(&mut buffer)?;
            if read == 0 {
                return Ok(self.produced - start);
            }
            output.write_all(&buffer[..read])?;
        }
    }

    fn exactly(&mut self, buf: &mut [u8]) -> Result<bool> {
        let mut filled = 0usize;
        while filled < buf.len() {
            match self.inner.read(&mut buf[filled..]) {
                Ok(0) if filled == 0 => return Ok(false),
                Ok(0) => return Err(Error::malformed("zstd stream ends in the middle of a field")),
                Ok(n) => filled += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::from(e)),
            }
        }
        Ok(true)
    }

    fn step(&mut self) -> Result<()> {
        match self.open.is_some() {
            false => self.start_frame(),
            true => self.block(),
        }
    }

    fn start_frame(&mut self) -> Result<()> {
        let mut magic = [0u8; 4];
        if !self.exactly(&mut magic)? {
            self.finished = true;
            return Ok(());
        }
        let magic = u32::from_le_bytes(magic);

        if (SKIPPABLE_MAGIC_LOW..=SKIPPABLE_MAGIC_HIGH).contains(&magic) {
            let mut size = [0u8; 4];
            if !self.exactly(&mut size)? {
                return Err(Error::malformed("zstd skippable frame has no length"));
            }
            let size = u32::from_le_bytes(size) as u64;
            std::io::copy(&mut (&mut self.inner).take(size), &mut std::io::sink())?;
            return Ok(());
        }

        if magic != MAGIC {
            return Err(Error::malformed(format!("not a zstd frame: magic {magic:#010x}")));
        }

        let mut descriptor = [0u8; 1];
        if !self.exactly(&mut descriptor)? {
            return Err(Error::malformed("zstd stream ends before its frame header"));
        }
        let mut header = vec![0u8; FrameHeader::length_of(descriptor[0])];
        header[0] = descriptor[0];
        if header.len() > 1 && !self.exactly(&mut header[1..])? {
            return Err(Error::malformed("zstd frame header is truncated"));
        }

        let parsed = FrameHeader::parse(&header)?;
        if parsed.window_size > self.allowed_window {
            return Err(Error::malformed(format!("zstd frame declares a {} byte window, past the {} this reader allows", parsed.window_size, self.allowed_window)));
        }
        let window_size = if parsed.window_size == 0 { 1 << 20 } else { parsed.window_size };

        self.window.reset_dictionary();
        self.window.set_dictionary_size(window_size.min(MAX_WINDOW) as usize);

        self.open = Some(Open { window_size: parsed.window_size, content_size: parsed.content_size, has_checksum: parsed.has_checksum, start: self.window.total(), hashed: self.window.total(), digest: XxHash64::new(0), frame: Frame { repeats: [1, 4, 8], ..Default::default() } });
        Ok(())
    }

    fn block(&mut self) -> Result<()> {
        let mut head = [0u8; 3];
        if !self.exactly(&mut head)? {
            return Err(Error::malformed("zstd stream ends before a block header"));
        }
        let value = head[0] as u32 | ((head[1] as u32) << 8) | ((head[2] as u32) << 16);

        let last = value & 1 != 0;
        let kind = (value >> 1) & 0x3;
        let size = (value >> 3) as usize;

        let limit = self.open.as_ref().map_or(MAX_BLOCK, |open| block_limit(open.window_size));
        if size > limit {
            return Err(Error::malformed(format!("zstd block claims {size} bytes, past the {limit} its frame allows")));
        }
        let stored = if kind == 1 { 1 } else { size };

        let mut body = std::mem::take(&mut self.scratch);
        body.clear();
        body.resize(stored, 0);
        let filled = stored == 0 || self.exactly(&mut body)?;
        if !filled {
            self.scratch = body;
            return Err(Error::malformed("zstd block ends before the bytes it declares"));
        }

        let outcome = self.decode_block(kind, size, &body, last);
        self.scratch = body;
        outcome
    }

    fn decode_block(&mut self, kind: u32, size: usize, body: &[u8], last: bool) -> Result<()> {
        let open = self.open.as_mut().expect("a frame is open");
        let window_size = open.window_size;

        match kind {
            0 => self.window.extend(body),
            1 => {
                let byte = *body.first().ok_or_else(|| Error::malformed("zstd RLE block has no byte"))?;
                self.window.repeat(byte, size);
            }
            2 => decode_compressed_block(body, &mut self.window, &mut open.frame, window_size)?,
            _ => return Err(Error::malformed("zstd block uses the reserved type 3")),
        }

        let open = self.open.as_mut().expect("a frame is open");
        if open.has_checksum {
            open.digest.update(self.window.since(open.hashed));
            open.hashed = self.window.total();
        }

        if !last {
            return Ok(());
        }

        let produced = self.window.total() - open.start;
        if let Some(want) = open.content_size
            && produced != want
        {
            return Err(Error::malformed(format!("zstd frame produced {produced} bytes, not the {want} its header declared")));
        }

        let expected = open.has_checksum.then(|| open.digest.finish() as u32);
        self.open = None;

        if let Some(expected) = expected {
            let mut stored = [0u8; 4];
            if !self.exactly(&mut stored)? {
                return Err(Error::malformed("zstd frame ends before its checksum"));
            }
            if expected != u32::from_le_bytes(stored) {
                return Err(Error::malformed("zstd frame failed its content checksum"));
            }
        }

        Ok(())
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.window.pending() == 0 && !self.finished {
            self.window.drain();
            self.step()?;
        }
        let taken = self.window.take(buf);
        self.produced += taken as u64;
        Ok(taken)
    }
}

fn block_limit(window_size: u64) -> usize { window_size.min(MAX_BLOCK as u64) as usize }

fn decode_compressed_block(body: &[u8], out: &mut Window, frame: &mut Frame, window_size: u64) -> Result<()> {
    let limit = block_limit(window_size);
    let (literals, used) = decode_literals(body, frame)?;
    if literals.len() > limit {
        return Err(Error::malformed(format!("zstd literals regenerate {} bytes, past the {limit} a block may hold", literals.len())));
    }
    let mut target = sequences::Target { out, window_size, limit };
    sequences::execute(&body[used..], &literals, &mut target, &mut frame.tables, &mut frame.repeats)
}

fn decode_literals(body: &[u8], frame: &mut Frame) -> Result<(Vec<u8>, usize)> {
    let first = *body.first().ok_or_else(|| Error::malformed("zstd literals section is empty"))?;
    let kind = first & 0x3;
    let format = (first >> 2) & 0x3;

    match kind {
        0 | 1 => {
            let (regenerated, header_len) = match format {
                0 | 2 => ((first >> 3) as usize, 1),
                1 => {
                    let second = *body.get(1).ok_or_else(|| Error::malformed("zstd literals header is truncated"))?;
                    (((first >> 4) as usize) | ((second as usize) << 4), 2)
                }
                _ => {
                    let second = *body.get(1).ok_or_else(|| Error::malformed("zstd literals header is truncated"))?;
                    let third = *body.get(2).ok_or_else(|| Error::malformed("zstd literals header is truncated"))?;
                    (((first >> 4) as usize) | ((second as usize) << 4) | ((third as usize) << 12), 3)
                }
            };

            if kind == 0 {
                let data = body.get(header_len..header_len + regenerated).ok_or_else(|| Error::malformed("zstd raw literals run past the section"))?;
                Ok((data.to_vec(), header_len + regenerated))
            } else {
                let byte = *body.get(header_len).ok_or_else(|| Error::malformed("zstd RLE literals have no byte"))?;
                Ok((vec![byte; regenerated], header_len + 1))
            }
        }

        _ => {
            let treeless = kind == 3;
            let (regenerated, compressed, streams, header_len) = parse_compressed_literals_header(body, format)?;

            let section = body.get(header_len..header_len + compressed).ok_or_else(|| Error::malformed("zstd compressed literals run past the section"))?;

            let table_len = if treeless {
                0
            } else {
                let (table, used) = huffman::Table::parse(section)?;
                frame.literals = Some(table);
                used
            };

            let table = frame.literals.as_ref().ok_or_else(|| Error::malformed("zstd treeless literals reuse a table that was never sent"))?;

            let payload = &section[table_len..];
            let mut out = vec![0u8; regenerated];
            if streams == 1 {
                decode_literal_stream(payload, table, &mut out)?;
            } else {
                decode_four_literal_streams(payload, table, &mut out)?;
            }

            Ok((out, header_len + compressed))
        }
    }
}

fn parse_compressed_literals_header(body: &[u8], format: u8) -> Result<(usize, usize, usize, usize)> {
    let need = match format {
        0 | 1 => 3,
        2 => 4,
        _ => 5,
    };
    let head = body.get(..need).ok_or_else(|| Error::malformed("zstd literals header is truncated"))?;

    let value = head.iter().enumerate().fold(0u64, |acc, (i, &b)| acc | ((b as u64) << (8 * i)));
    let streams = if format == 0 { 1 } else { 4 };

    let (regenerated, compressed) = match format {
        0 | 1 => (((value >> 4) & 0x3FF) as usize, ((value >> 14) & 0x3FF) as usize),
        2 => (((value >> 4) & 0x3FFF) as usize, ((value >> 18) & 0x3FFF) as usize),
        _ => (((value >> 4) & 0x3FFFF) as usize, ((value >> 22) & 0x3FFFF) as usize),
    };

    Ok((regenerated, compressed, streams, need))
}

fn decode_literal_stream(data: &[u8], table: &huffman::Table, out: &mut [u8]) -> Result<()> {
    let mut bits = bits::BackwardBits::new(data)?;
    table.decode_into(&mut bits, out);
    if !bits.is_finished() {
        return Err(unspent_literals());
    }
    Ok(())
}

#[cold]
fn unspent_literals() -> Error { Error::malformed("zstd literal stream does not end where its literals do") }

fn decode_four_literal_streams(data: &[u8], table: &huffman::Table, out: &mut [u8]) -> Result<()> {
    let count = out.len();
    let jump = data.get(..6).ok_or_else(|| Error::malformed("zstd four-stream literals have no jump table"))?;
    let first = u16::from_le_bytes([jump[0], jump[1]]) as usize;
    let second = u16::from_le_bytes([jump[2], jump[3]]) as usize;
    let third = u16::from_le_bytes([jump[4], jump[5]]) as usize;

    let body = &data[6..];
    let fourth = body.len().checked_sub(first + second + third).ok_or_else(|| Error::malformed("zstd literal stream sizes exceed the section"))?;

    if count < MIN_FOUR_STREAM_LITERALS {
        return Err(Error::malformed("zstd four-stream literals regenerate too few bytes to fill four streams"));
    }

    let per_stream = count.div_ceil(4);
    if per_stream * 3 > count {
        return Err(Error::malformed("zstd four-stream literals declare fewer bytes than their streams hold"));
    }

    let mut slices = [[].as_slice(); 4];
    let mut offset = 0usize;
    for (slot, size) in slices.iter_mut().zip([first, second, third, fourth]) {
        *slot = body.get(offset..offset + size).ok_or_else(|| Error::malformed("zstd literal stream runs past the section"))?;
        offset += size;
    }

    let mut readers = [bits::BackwardBits::new(slices[0])?, bits::BackwardBits::new(slices[1])?, bits::BackwardBits::new(slices[2])?, bits::BackwardBits::new(slices[3])?];

    let last = count - per_stream * 3;
    let decoder = table.decoder();
    let (head, tail) = out.split_at_mut(per_stream * 3);
    let mut quarters = head.chunks_exact_mut(per_stream);
    let first_three: [&mut [u8]; 3] = [quarters.next().unwrap(), quarters.next().unwrap(), quarters.next().unwrap()];
    let [one, two, three] = first_three;

    let shared = last.min(per_stream);
    for at in 0..shared {
        one[at] = decoder.next(&mut readers[0]);
        two[at] = decoder.next(&mut readers[1]);
        three[at] = decoder.next(&mut readers[2]);
        tail[at] = decoder.next(&mut readers[3]);
    }

    for at in shared..per_stream {
        one[at] = decoder.next(&mut readers[0]);
        two[at] = decoder.next(&mut readers[1]);
        three[at] = decoder.next(&mut readers[2]);
    }

    for slot in &mut tail[shared..last] {
        *slot = decoder.next(&mut readers[3]);
    }

    if readers.iter().any(|reader| !reader.is_finished()) {
        return Err(unspent_literals());
    }

    Ok(())
}
