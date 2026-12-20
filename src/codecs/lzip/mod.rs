use std::io::{Read, Write};

use crate::codecs::lzma::decode::{LzmaDecoder, Properties};
use crate::codecs::lzma::encode::{Encoder, Finder, MATCH_MAX_LEN, RangeEncoder, Sliding};
use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::io::CountingWriter;

pub const MAGIC: [u8; 4] = *b"LZIP";

const HEADER_LEN: usize = 6;
const TRAILER_LEN: usize = 20;

const MIN_DICTIONARY: u32 = 1 << 12;

const LC: u32 = 3;
const LP: u32 = 0;
const PB: u32 = 2;

pub fn is_lzip(prefix: &[u8]) -> bool { prefix.len() >= 4 && prefix[..4] == MAGIC }

fn dictionary_code(wanted: u32) -> u8 {
    for exponent in 12..=29u32 {
        if 1u32 << exponent >= wanted {
            return exponent as u8;
        }
    }
    29
}

fn dictionary_size(coded: u8) -> Result<u32> {
    let exponent = (coded & 0x1f) as u32;
    if !(12..=29).contains(&exponent) {
        return Err(Error::malformed(format!("lzip dictionary exponent {exponent} is outside 12..=29")));
    }

    let base = 1u32 << exponent;
    let subtract = (base / 16) * ((coded >> 5) & 7) as u32;
    if base - subtract < MIN_DICTIONARY {
        return Err(Error::malformed(format!("lzip dictionary of {} bytes is below the {MIN_DICTIONARY} the format starts at", base - subtract)));
    }
    Ok(base - subtract)
}

struct Pending<R> {
    held: Vec<u8>,
    at: usize,
    inner: R,
}

impl<R: Read> Read for Pending<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.at < self.held.len() {
            let n = (self.held.len() - self.at).min(buf.len());
            buf[..n].copy_from_slice(&self.held[self.at..self.at + n]);
            self.at += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl<R: Read> Pending<R> {
    fn new(inner: R) -> Self { Pending { held: Vec::new(), at: 0, inner } }

    fn put_back(&mut self, bytes: Vec<u8>) {
        self.held = bytes;
        self.at = 0;
    }

    /// Fills as much of `buf` as the input still holds, and says how much
    /// that was.
    fn some(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut filled = 0usize;
        while filled < buf.len() {
            match self.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::from(e)),
            }
        }
        Ok(filled)
    }
}

enum Stage<R> {
    Between(Pending<R>),
    Member(Box<LzmaDecoder<Pending<R>>>, crate::utils::crc32::Crc32, u64),
    Done,
    Failed,
}

pub struct Reader<R> {
    stage: Stage<R>,
    members: u64,
    allowed_dictionary: u64,
}

impl<R: Read> Reader<R> {
    pub fn new(inner: R) -> Self { Reader { stage: Stage::Between(Pending::new(inner)), members: 0, allowed_dictionary: u64::MAX } }

    /// Refuse any member that declares a dictionary larger than `bytes`.
    ///
    /// A member header declares the dictionary its matches reach back over,
    /// and a decoder may come to hold that much. The format allows up to
    /// 512 MiB.
    pub fn limit_dictionary(mut self, bytes: u64) -> Self {
        self.allowed_dictionary = bytes;
        self
    }

    /// Reads the next member header, or decides that the stream is over.
    ///
    /// The first member has to be there. After it, the rule is lzip's own:
    /// whatever follows the last member is trailing data and is ignored,
    /// unless it looks like a member header that was damaged or cut short,
    /// in which case a member has probably been lost and that is an error.
    fn start_member(&mut self, mut source: Pending<R>) -> Result<()> {
        let mut header = [0u8; HEADER_LEN];
        let held = source.some(&mut header)?;
        let first = self.members == 0;

        if held < HEADER_LEN {
            let seen = held.min(MAGIC.len());
            if first {
                return Err(Error::malformed("lzip stream is too short to hold a member header"));
            }
            if seen > 0 && header[..seen] == MAGIC[..seen] {
                return Err(Error::malformed("lzip stream ends inside a member header"));
            }
            self.stage = Stage::Done;
            return Ok(());
        }

        if header[..4] != MAGIC {
            let matching = header.iter().zip(MAGIC).filter(|(found, wanted)| *found == wanted).count();
            if first {
                return Err(Error::malformed("lzip member does not start with the LZIP magic"));
            }
            if matching > 1 {
                return Err(Error::malformed("lzip member header is corrupt"));
            }
            self.stage = Stage::Done;
            return Ok(());
        }
        if header[4] != 1 {
            return Err(Error::Unsupported(Unsupported::Other("an lzip stream of a version other than 1")));
        }

        let dict = dictionary_size(header[5])?;
        if dict as u64 > self.allowed_dictionary {
            return Err(Error::MemoryLimit { needed: dict as u64, limit: self.allowed_dictionary, what: "the dictionary an lzip member declares" });
        }
        let props = Properties { lc: LC, lp: LP, pb: PB, dict_size: dict };

        self.members += 1;
        self.stage = Stage::Member(Box::new(LzmaDecoder::new(source, props, None)?), crate::utils::crc32::Crc32::new(), 0);
        Ok(())
    }

    fn finish_member(&mut self, decoder: LzmaDecoder<Pending<R>>, crc: crate::utils::crc32::Crc32, produced: u64) -> Result<()> {
        let packed = decoder.consumed() as u64;
        let (mut source, leftover) = decoder.into_parts();
        source.put_back(leftover);

        let mut trailer = [0u8; TRAILER_LEN];
        if source.some(&mut trailer)? < TRAILER_LEN {
            return Err(Error::malformed("lzip member has no trailer"));
        }

        let stored_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let stored_size = u64::from_le_bytes(trailer[4..12].try_into().expect("eight bytes"));
        let stored_member = u64::from_le_bytes(trailer[12..20].try_into().expect("eight bytes"));

        let computed = crc.finish();
        if computed != stored_crc {
            return Err(Error::ChecksumMismatch { entry: "lzip member".to_owned(), expected: stored_crc, found: computed });
        }
        if produced != stored_size {
            return Err(Error::SizeMismatch { entry: "lzip member".to_owned(), expected: stored_size, found: produced });
        }

        let member = HEADER_LEN as u64 + packed + TRAILER_LEN as u64;
        if member != stored_member {
            return Err(Error::malformed(format!("lzip member is {member} bytes long, but its trailer records {stored_member}")));
        }

        self.start_member(source)
    }

    fn advance(&mut self, buf: &mut [u8]) -> Result<usize> {
        loop {
            match std::mem::replace(&mut self.stage, Stage::Failed) {
                Stage::Done => {
                    self.stage = Stage::Done;
                    return Ok(0);
                }
                Stage::Failed => return Err(Error::malformed("the lzip stream already failed and cannot be read further")),
                Stage::Between(source) => self.start_member(source)?,
                Stage::Member(mut decoder, mut crc, produced) => {
                    let n = decoder.read(buf)?;
                    if n > 0 {
                        crc.update(&buf[..n]);
                        self.stage = Stage::Member(decoder, crc, produced + n as u64);
                        return Ok(n);
                    }
                    self.finish_member(*decoder, crc, produced)?;
                }
            }
        }
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        Ok(self.advance(buf)?)
    }
}

pub struct Writer<W: Write> {
    coder: RangeEncoder<CountingWriter<W>>,
    encoder: Encoder,
    finder: Finder,
    window: Sliding,
    crc: crate::utils::crc32::Crc32,
    props: Properties,
    at: usize,
    header_len: u64,
}

impl<W: Write> Writer<W> {
    pub fn new(mut out: W, depth: usize, level: crate::codecs::Level) -> Result<Self> {
        let dict = crate::codecs::lzma::encode::dictionary_at(usize::MAX, level).clamp(1 << 12, 1 << 29);
        let code = dictionary_code(dict);
        let dict = 1u32 << code;

        out.write_all(&MAGIC)?;
        out.write_all(&[1, code])?;
        let out = CountingWriter::new(out, 0);

        let props = Properties { lc: LC, lp: LP, pb: PB, dict_size: dict };
        let window = dict as usize;

        Ok(Writer { coder: RangeEncoder::new(out), encoder: Encoder::new(props), finder: Finder::new(usize::MAX, window, depth), window: Sliding::new(window + MATCH_MAX_LEN as usize), crc: crate::utils::crc32::Crc32::new(), props, at: 0, header_len: HEADER_LEN as u64 })
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        self.crc.update(bytes);
        self.window.push(bytes);
        self.drain(false)
    }

    pub fn finish(mut self) -> Result<W> {
        self.drain(true)?;

        let at = self.at;
        self.encoder.encode_end_marker(at, &mut self.coder)?;

        let crc = self.crc.finish();
        let header_len = self.header_len;

        let counted = self.coder.finish()?;
        let member_size = header_len + counted.offset() + TRAILER_LEN as u64;
        let mut out = counted.into_inner();

        out.write_all(&crc.to_le_bytes())?;
        out.write_all(&(at as u64).to_le_bytes())?;
        out.write_all(&member_size.to_le_bytes())?;
        out.flush()?;
        Ok(out)
    }

    fn drain(&mut self, last: bool) -> Result<()> {
        // A match cannot run on past the end of a span, so the spans are
        // long: each end costs a match cut in two.
        const CHUNK: usize = 1 << 20;
        let reserve = if last { 0 } else { MATCH_MAX_LEN as usize + 1 };

        loop {
            let usable = (self.window.end() - self.at).saturating_sub(reserve);
            if usable == 0 || (!last && usable < CHUNK) {
                break;
            }

            let end = self.at + usable.min(CHUNK);
            let Writer { coder, encoder, finder, window, at, .. } = self;
            encoder.encode_span(&window.feed(), *at, end, finder, coder)?;
            *at = end;
        }

        self.window.retain(self.at, self.props.dict_size as usize + MATCH_MAX_LEN as usize);
        Ok(())
    }
}

pub fn compress_at(data: &[u8], depth: usize, level: crate::codecs::Level) -> Result<Vec<u8>> {
    static NEVER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    compress_at_unless(data, depth, level, &NEVER)
}

/// [`compress_at`], given up within a megabyte or so once `stop` is raised.
pub(crate) fn compress_at_unless(data: &[u8], depth: usize, level: crate::codecs::Level, stop: &std::sync::atomic::AtomicBool) -> Result<Vec<u8>> {
    let mut writer = Writer::new(Vec::with_capacity(data.len() / 2 + 64), depth, level)?;
    for piece in data.chunks(1 << 20) {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        writer.push(piece)?;
    }
    writer.finish()
}

/// Decode every member in `data`.
///
/// `size_hint` sizes the first allocation only. This is [`Reader`] run to its
/// end, so the two accept and refuse the same streams.
pub fn decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Reader::new(data).read_to_end(&mut out)?;
    Ok(out)
}
