use std::io::{Read, Write};

use crate::codecs::deflate::{DeflateEncoder, InflateReader};
use crate::codecs::{Encoder, Level};
use crate::utils::crc32::Crc32;
use crate::utils::error::{Error, Result, Unsupported};

pub const MAGIC: [u8; 2] = [0x1f, 0x8b];

const DEFLATE: u8 = 8;

const FTEXT: u8 = 1 << 0;
const FHCRC: u8 = 1 << 1;
const FEXTRA: u8 = 1 << 2;
const FNAME: u8 = 1 << 3;
const FCOMMENT: u8 = 1 << 4;
const RESERVED: u8 = 0xe0;

const OS_UNKNOWN: u8 = 255;

pub fn is_gzip(prefix: &[u8]) -> bool { prefix.len() >= 2 && prefix[..2] == MAGIC }

#[derive(Debug, Clone, Default)]
pub struct Member {
    pub name: Option<Vec<u8>>,
    pub comment: Option<Vec<u8>>,
    pub extra: Option<Vec<u8>>,
    pub mtime: u32,
    pub text: bool,
}

fn parse_header(data: &[u8]) -> Result<usize> {
    if data.len() < 10 {
        return Err(Error::malformed("gzip member is too short to hold a header"));
    }
    if data[..2] != MAGIC {
        return Err(Error::malformed("gzip member does not start with 1f 8b"));
    }
    if data[2] != DEFLATE {
        return Err(Error::Unsupported(Unsupported::CompressionMethod(data[2] as u16)));
    }

    let flags = data[3];
    if flags & RESERVED != 0 {
        return Err(Error::malformed("gzip header sets reserved flag bits"));
    }

    let mut at = 10usize;

    if flags & FEXTRA != 0 {
        if at + 2 > data.len() {
            return Err(Error::malformed("gzip extra field length is truncated"));
        }
        let len = u16::from_le_bytes([data[at], data[at + 1]]) as usize;
        at += 2;
        if at + len > data.len() {
            return Err(Error::malformed("gzip extra field is truncated"));
        }
        at += len;
    }

    if flags & FNAME != 0 {
        at = take_cstring(data, at, "name")?;
    }

    if flags & FCOMMENT != 0 {
        at = take_cstring(data, at, "comment")?;
    }

    if flags & FHCRC != 0 {
        if at + 2 > data.len() {
            return Err(Error::malformed("gzip header crc is truncated"));
        }
        let stored = u16::from_le_bytes([data[at], data[at + 1]]);
        let computed = (crate::utils::crc32::checksum(&data[..at]) & 0xffff) as u16;
        if stored != computed {
            return Err(Error::malformed(format!("gzip header crc mismatch: stored {stored:#06x}, computed {computed:#06x}")));
        }
        at += 2;
    }

    Ok(at)
}

fn take_cstring(data: &[u8], at: usize, what: &str) -> Result<usize> {
    let end = data[at..].iter().position(|&b| b == 0).ok_or_else(|| Error::malformed(format!("gzip {what} field is not terminated")))?;
    Ok(at + end + 1)
}

pub fn decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    let mut at = 0usize;
    let mut members = 0usize;

    while at < data.len() {
        if data[at..].iter().all(|&b| b == 0) || (members > 0 && !data[at..].starts_with(&MAGIC)) {
            break;
        }

        at += parse_header(&data[at..])?;
        members += 1;

        let start = out.len();
        let mut reader = InflateReader::new(&data[at..]);
        reader.read_to_end(&mut out)?;
        at += reader.consumed();

        if at + 8 > data.len() {
            return Err(Error::malformed("gzip member has no trailer"));
        }
        let stored_crc = u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
        let stored_len = u32::from_le_bytes([data[at + 4], data[at + 5], data[at + 6], data[at + 7]]);
        at += 8;

        let produced = &out[start..];
        let computed = crate::utils::crc32::checksum(produced);
        if computed != stored_crc {
            return Err(Error::ChecksumMismatch { entry: "gzip member".to_owned(), expected: stored_crc, found: computed });
        }
        if produced.len() as u32 != stored_len {
            return Err(Error::SizeMismatch { entry: "gzip member".to_owned(), expected: stored_len as u64, found: produced.len() as u64 });
        }
    }

    Ok(out)
}

pub fn compress(data: &[u8], level: Level, member: &Member) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_header(&mut out, member)?;

    let mut encoder = Box::new(DeflateEncoder::new(&mut out, level));
    encoder.write_all(data)?;
    encoder.finish()?;

    out.extend_from_slice(&crate::utils::crc32::checksum(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    Ok(out)
}

fn write_header(out: &mut Vec<u8>, member: &Member) -> Result<()> {
    if member.extra.as_ref().is_some_and(|extra| extra.len() > u16::MAX as usize) {
        return Err(Error::Unsupported(Unsupported::Other("a gzip extra field longer than 65,535 bytes, the most the format can record")));
    }
    if member.name.as_ref().is_some_and(|name| name.contains(&0)) {
        return Err(Error::Unsupported(Unsupported::Other("a gzip member name holding a zero byte, which ends the name in the header")));
    }
    if member.comment.as_ref().is_some_and(|comment| comment.contains(&0)) {
        return Err(Error::Unsupported(Unsupported::Other("a gzip member comment holding a zero byte, which ends the comment in the header")));
    }

    let mut flags = 0u8;
    if member.text {
        flags |= FTEXT;
    }
    if member.extra.is_some() {
        flags |= FEXTRA;
    }
    if member.name.is_some() {
        flags |= FNAME;
    }
    if member.comment.is_some() {
        flags |= FCOMMENT;
    }

    out.extend_from_slice(&MAGIC);
    out.push(DEFLATE);
    out.push(flags);
    out.extend_from_slice(&member.mtime.to_le_bytes());
    out.push(0);
    out.push(OS_UNKNOWN);

    if let Some(extra) = &member.extra {
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(extra);
    }
    if let Some(name) = &member.name {
        out.extend_from_slice(name);
        out.push(0);
    }
    if let Some(comment) = &member.comment {
        out.extend_from_slice(comment);
        out.push(0);
    }

    Ok(())
}

pub struct GzipEncoder<W: Write> {
    inner: Option<DeflateEncoder<W>>,
    crc: Crc32,
    length: u64,
}

impl<W: Write> GzipEncoder<W> {
    pub fn new(mut out: W, level: Level) -> Result<Self> {
        let mut header = Vec::new();
        write_header(&mut header, &Member::default())?;
        out.write_all(&header)?;

        Ok(GzipEncoder { inner: Some(DeflateEncoder::new(out, level)), crc: Crc32::new(), length: 0 })
    }

    pub fn finish(mut self) -> Result<W> {
        let encoder = self.inner.take().expect("encoder is present until finish");
        let mut out = encoder.finish_inner()?;

        out.write_all(&self.crc.finish().to_le_bytes())?;
        out.write_all(&(self.length as u32).to_le_bytes())?;
        out.flush()?;
        Ok(out)
    }
}

impl<W: Write> Write for GzipEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let encoder = self.inner.as_mut().expect("encoder is present until finish");
        encoder.write_all(buf)?;
        self.crc.update(buf);
        self.length += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

struct Feed<R> {
    pending: Vec<u8>,
    at: usize,
    inner: R,
}

impl<R: Read> Feed<R> {
    fn new(pending: Vec<u8>, inner: R) -> Self { Feed { pending, at: 0, inner } }

    fn into_parts(self) -> (R, Vec<u8>) { (self.inner, self.pending[self.at..].to_vec()) }

    fn up_to(&mut self, count: usize) -> std::io::Result<Vec<u8>> {
        let mut out = vec![0u8; count];
        let mut filled = 0usize;

        while filled < count {
            match self.read(&mut out[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }

        out.truncate(filled);
        Ok(out)
    }

    fn exact(&mut self, count: usize) -> std::io::Result<Option<Vec<u8>>> {
        let out = self.up_to(count)?;
        if out.is_empty() {
            return Ok(None);
        }
        if out.len() < count {
            return Err(Error::malformed("gzip member ends mid-header").into());
        }
        Ok(Some(out))
    }

    fn byte(&mut self) -> std::io::Result<u8> {
        let mut one = [0u8; 1];
        loop {
            match self.read(&mut one) {
                Ok(0) => return Err(Error::malformed("gzip header field is not terminated").into()),
                Ok(_) => return Ok(one[0]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

impl<R: Read> Read for Feed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.at < self.pending.len() {
            let n = (self.pending.len() - self.at).min(buf.len());
            buf[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
            self.at += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

pub struct GzipReader<R> {
    stage: Stage<R>,
    crc: Crc32,
    produced: u32,
    members: u64,
}

enum Stage<R> {
    Between(Option<(R, Vec<u8>)>),
    Member(Box<InflateReader<Feed<R>>>),
    Done,
    Failed,
}

impl<R: Read> GzipReader<R> {
    pub fn new(inner: R) -> Self { GzipReader { stage: Stage::Between(Some((inner, Vec::new()))), crc: Crc32::new(), produced: 0, members: 0 } }

    fn start_member(&mut self, inner: R, pending: Vec<u8>) -> std::io::Result<bool> {
        let mut feed = Feed::new(pending, inner);

        let mut fixed = feed.up_to(10)?;
        if fixed.iter().all(|&b| b == 0) || (self.members > 0 && !fixed.starts_with(&MAGIC)) {
            self.stage = Stage::Done;
            return Ok(false);
        }
        if fixed.len() < 10 {
            return Err(Error::malformed("gzip member ends mid-header").into());
        }
        if fixed[..2] != MAGIC {
            return Err(Error::malformed("gzip member does not start with 1f 8b").into());
        }
        if fixed[2] != DEFLATE {
            return Err(Error::Unsupported(Unsupported::CompressionMethod(fixed[2] as u16)).into());
        }

        let flags = fixed[3];
        if flags & RESERVED != 0 {
            return Err(Error::malformed("gzip header sets reserved flag bits").into());
        }

        if flags & FEXTRA != 0 {
            let len = feed.exact(2)?.ok_or_else(|| Error::malformed("gzip extra field has no length"))?;
            fixed.extend_from_slice(&len);
            let len = u16::from_le_bytes([len[0], len[1]]) as usize;
            if len > 0 {
                fixed.extend_from_slice(&feed.exact(len)?.ok_or_else(|| Error::malformed("gzip extra field runs past the member"))?);
            }
        }
        for present in [flags & FNAME != 0, flags & FCOMMENT != 0] {
            if present {
                loop {
                    let byte = feed.byte()?;
                    if flags & FHCRC != 0 {
                        fixed.push(byte);
                    }
                    if byte == 0 {
                        break;
                    }
                }
            }
        }
        if flags & FHCRC != 0 {
            let stored = feed.exact(2)?.ok_or_else(|| Error::malformed("gzip header checksum is truncated"))?;
            let stored = u16::from_le_bytes([stored[0], stored[1]]);
            let computed = (crate::utils::crc32::checksum(&fixed) & 0xffff) as u16;
            if stored != computed {
                return Err(Error::malformed(format!("gzip header crc mismatch: stored {stored:#06x}, computed {computed:#06x}")).into());
            }
        }

        self.members += 1;
        self.crc = Crc32::new();
        self.produced = 0;
        self.stage = Stage::Member(Box::new(InflateReader::new(feed)));
        Ok(true)
    }

    fn finish_member(&mut self, reader: InflateReader<Feed<R>>) -> std::io::Result<()> {
        let (feed, rest) = reader.into_parts();
        let (inner, unread) = feed.into_parts();

        let mut leftover = rest;
        leftover.extend_from_slice(&unread);

        let mut feed = Feed::new(leftover, inner);
        let trailer = feed.exact(8)?.ok_or_else(|| Error::malformed("gzip member has no trailer"))?;

        let stored_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let stored_len = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);

        let computed = self.crc.finish();
        if computed != stored_crc {
            return Err(Error::ChecksumMismatch { entry: "gzip member".to_owned(), expected: stored_crc, found: computed }.into());
        }
        if self.produced != stored_len {
            return Err(Error::SizeMismatch { entry: "gzip member".to_owned(), expected: stored_len as u64, found: self.produced as u64 }.into());
        }

        let (inner, pending) = feed.into_parts();
        self.stage = Stage::Between(Some((inner, pending)));
        Ok(())
    }
}

impl<R: Read> Read for GzipReader<R> {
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

impl<R: Read> GzipReader<R> {
    fn advance(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match &mut self.stage {
                Stage::Done => return Ok(0),
                Stage::Failed => return Err(Error::malformed("the gzip stream already failed and cannot be read further").into()),

                Stage::Between(slot) => {
                    let (inner, pending) = slot.take().expect("a stream between members always has its reader");
                    if !self.start_member(inner, pending)? {
                        return Ok(0);
                    }
                }

                Stage::Member(reader) => {
                    let n = reader.read(buf)?;
                    if n > 0 {
                        self.crc.update(&buf[..n]);
                        self.produced = self.produced.wrapping_add(n as u32);
                        return Ok(n);
                    }

                    let Stage::Member(reader) = std::mem::replace(&mut self.stage, Stage::Done) else { unreachable!("the stage was just matched as a member") };
                    self.finish_member(*reader)?;
                }
            }
        }
    }
}
