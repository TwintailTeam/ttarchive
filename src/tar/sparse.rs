use std::io::{Read, Seek, SeekFrom, Write};

use crate::tar::pax::Attributes;
use crate::utils::error::{Error, Result};
use crate::utils::limits::{self, MemoryLimit};

pub(crate) fn room_for(declared: u64, what: &str) -> Result<Vec<u8>> {
    let len = usize::try_from(declared).map_err(|_| Error::malformed(format!("tar {what} claims {declared} bytes, more than this build can address")))?;
    limits::zeroed(len)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Segment {
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Map {
    pub(crate) segments: Vec<Segment>,
    pub(crate) real_size: u64,
    pub(crate) in_data: bool,
    pub(crate) stored: u64,
}

impl Map {
    pub(crate) fn is_empty(&self) -> bool { self.segments.is_empty() }

    pub(crate) fn stored_size(&self) -> u64 { self.segments.iter().map(|s| s.length).sum() }

    pub(crate) fn validate(&self) -> Result<()> {
        let mut reach = 0u64;
        for segment in &self.segments {
            if segment.offset < reach {
                return Err(Error::malformed("tar sparse map segments overlap or move backwards"));
            }
            reach = segment.offset.checked_add(segment.length).ok_or_else(|| Error::malformed("tar sparse segment overflows"))?;
            if reach > self.real_size {
                return Err(Error::malformed("tar sparse segment reaches past the declared size"));
            }
        }
        Ok(())
    }
}

pub(crate) fn from_pax(attributes: &Attributes) -> Result<Option<Map>> {
    if attributes.number("GNU.sparse.major") == Some(1) {
        let real_size = attributes.number("GNU.sparse.realsize").ok_or_else(|| Error::malformed("a PAX 1.0 sparse entry gives no real size"))?;
        return Ok(Some(Map { segments: Vec::new(), real_size, in_data: true, stored: 0 }));
    }

    let Some(real_size) = attributes.number("GNU.sparse.realsize").or_else(|| attributes.number("GNU.sparse.size")) else {
        return Ok(None);
    };

    if let Some(raw) = attributes.text("GNU.sparse.map") {
        let mut numbers = Vec::new();
        for part in raw.split(',') {
            if part.is_empty() {
                continue;
            }
            numbers.push(part.parse::<u64>().map_err(|_| Error::malformed("tar sparse map holds a non-numeric field"))?);
        }

        if numbers.len() % 2 != 0 {
            return Err(Error::malformed("tar sparse map has an odd number of fields"));
        }

        let segments = numbers.chunks(2).map(|pair| Segment { offset: pair[0], length: pair[1] }).collect();
        let map = Map { segments, real_size, in_data: false, stored: 0 };
        map.validate()?;
        return Ok(Some(map));
    }

    let offsets: Vec<u64> = numbers_of(attributes, "GNU.sparse.offset")?;
    let lengths: Vec<u64> = numbers_of(attributes, "GNU.sparse.numbytes")?;

    if offsets.len() != lengths.len() {
        return Err(Error::malformed("tar sparse records pair an offset with no length"));
    }

    let segments = offsets.into_iter().zip(lengths).map(|(offset, length)| Segment { offset, length }).collect();
    let map = Map { segments, real_size, in_data: false, stored: 0 };
    map.validate()?;
    Ok(Some(map))
}

fn numbers_of(attributes: &Attributes, key: &str) -> Result<Vec<u64>> { attributes.all(key).map(|raw| std::str::from_utf8(raw).ok().and_then(|text| text.trim().parse::<u64>().ok()).ok_or_else(|| Error::malformed(format!("tar sparse record {key} is not a number")))).collect() }

pub(crate) fn from_data(data: &[u8], real_size: u64) -> Result<(Map, usize)> {
    let mut at = 0usize;
    let mut next = || -> Result<u64> {
        let end = data[at..].iter().position(|&b| b == b'\n').ok_or_else(|| Error::malformed("a PAX 1.0 sparse map ends mid-number"))?;
        let text = std::str::from_utf8(&data[at..at + end]).map_err(|_| Error::malformed("a PAX 1.0 sparse map is not ascii"))?;
        let value = text.trim().parse::<u64>().map_err(|_| Error::malformed("a PAX 1.0 sparse map holds a non-numeric field"))?;
        at += end + 1;
        Ok(value)
    };

    let count = next()?;
    if count > (data.len() / 2) as u64 {
        return Err(Error::malformed(format!("a PAX 1.0 sparse map claims {count} segments, more than its own length allows")));
    }

    let mut segments = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let offset = next()?;
        let length = next()?;
        segments.push(Segment { offset, length });
    }

    let map = Map { segments, real_size, in_data: false, stored: 0 };
    map.validate()?;

    let used = at.div_ceil(BLOCK) * BLOCK;
    if used > data.len() {
        return Err(Error::malformed("a PAX 1.0 sparse entry ends inside the block holding its map"));
    }
    Ok((map, used))
}

fn fill_exact<R: Read + ?Sized>(input: &mut R, buffer: &mut [u8], short: &'static str) -> Result<()> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => return Err(Error::malformed(short)),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::from(e)),
        }
    }
    Ok(())
}

/// Read a PAX 1.0 map from the head of an entry's data, a block at a time.
///
/// Returns the map and how many of the entry's `stored` bytes it took up.
pub(crate) fn read_map<R: Read + ?Sized>(input: &mut R, real_size: u64, stored: u64, limit: MemoryLimit) -> Result<(Map, u64)> {
    let mut block = [0u8; BLOCK];
    let mut used = 0u64;

    let mut segments: Vec<Segment> = Vec::new();
    let mut digits: Option<u64> = None;
    let mut offset: Option<u64> = None;
    let mut wanted: Option<u64> = None;

    'map: loop {
        if stored - used < BLOCK as u64 {
            return Err(Error::malformed("a PAX 1.0 sparse entry ends inside the block holding its map"));
        }
        fill_exact(input, &mut block, "a PAX 1.0 sparse entry ends inside the block holding its map")?;
        used += BLOCK as u64;

        for &byte in &block {
            match byte {
                b'0'..=b'9' => digits = Some(digits.unwrap_or(0).checked_mul(10).and_then(|value| value.checked_add((byte - b'0') as u64)).ok_or_else(|| Error::malformed("a PAX 1.0 sparse map holds a number too large to be an offset"))?),
                b'\n' => {
                    let value = digits.take().ok_or_else(|| Error::malformed("a PAX 1.0 sparse map holds a non-numeric field"))?;
                    match wanted {
                        None => {
                            if value > stored / 4 {
                                return Err(Error::malformed(format!("a PAX 1.0 sparse map claims {value} segments, more than its own length allows")));
                            }
                            limit.allow(value.saturating_mul(size_of::<Segment>() as u64), "a tar sparse map")?;
                            wanted = Some(value);
                        }
                        Some(_) => match offset.take() {
                            None => offset = Some(value),
                            Some(offset) => segments.push(Segment { offset, length: value }),
                        },
                    }
                    if wanted == Some(segments.len() as u64) {
                        break 'map;
                    }
                }
                _ => return Err(Error::malformed("a PAX 1.0 sparse map holds a non-numeric field")),
            }
        }
    }

    let map = Map { segments, real_size, in_data: false, stored: 0 };
    map.validate()?;
    Ok((map, used))
}

/// Write a sparse entry's stored bytes where its map places them.
///
/// `input` supplies the stored bytes in order. Nothing is written between
/// the segments, so a file system that can leave a hole there does. The
/// caller sets the file's final length, since the last hole has no byte to
/// mark its end.
pub(crate) fn restore<R: Read + ?Sized, W: Write + Seek>(map: &Map, input: &mut R, out: &mut W, buffer: &mut [u8], mut on_bytes: impl FnMut(u64)) -> Result<()> {
    map.validate()?;

    for segment in &map.segments {
        if segment.length == 0 {
            continue;
        }
        out.seek(SeekFrom::Start(segment.offset))?;

        let mut left = segment.length;
        while left > 0 {
            let want = left.min(buffer.len() as u64) as usize;
            fill_exact(input, &mut buffer[..want], "tar sparse data is shorter than its map declares")?;
            out.write_all(&buffer[..want])?;
            left -= want as u64;
            on_bytes(want as u64);
        }
    }
    Ok(())
}

const BLOCK: usize = 512;

const MIN_HOLE: usize = BLOCK;

/// Finds the holes in a file as its bytes go by.
///
/// A run of at least a block of zeros is a hole; anything shorter stays with
/// the data around it. Data is kept in whole blocks.
#[derive(Default)]
pub(crate) struct Scanner {
    segments: Vec<Segment>,
    at: u64,
    data_from: Option<u64>,
    zeros_from: u64,
    zeros: u64,
}

impl Scanner {
    fn keep(&mut self, start: u64, end: u64) {
        let from = start / BLOCK as u64 * BLOCK as u64;
        let to = end.div_ceil(BLOCK as u64) * BLOCK as u64;

        match self.segments.last_mut() {
            Some(last) if last.offset + last.length >= from => last.length = to - last.offset,
            _ => self.segments.push(Segment { offset: from, length: to - from }),
        }
    }

    fn end_zero_run(&mut self) {
        if self.zeros == 0 {
            return;
        }
        if self.zeros < MIN_HOLE as u64 {
            self.data_from.get_or_insert(self.zeros_from);
        } else if let Some(start) = self.data_from.take() {
            self.keep(start, self.zeros_from);
        }
        self.zeros = 0;
    }

    pub(crate) fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if data[0] == 0 {
                let run = data.iter().position(|&b| b != 0).unwrap_or(data.len());
                if self.zeros == 0 {
                    self.zeros_from = self.at;
                }
                self.zeros += run as u64;
                self.at += run as u64;
                data = &data[run..];
            } else {
                self.end_zero_run();
                self.data_from.get_or_insert(self.at);
                let run = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                self.at += run as u64;
                data = &data[run..];
            }
        }
    }

    /// The map of a file of `real_size` bytes, of which everything not fed
    /// is taken to be zeros.
    pub(crate) fn finish(mut self, real_size: u64) -> Map {
        if self.at < real_size {
            if self.zeros == 0 {
                self.zeros_from = self.at;
            }
            self.zeros += real_size - self.at;
            self.at = real_size;
        }

        self.end_zero_run();
        if let Some(start) = self.data_from.take() {
            self.keep(start, self.at);
        }
        if let Some(last) = self.segments.last_mut() {
            last.length = last.length.min(real_size - last.offset);
        }

        // GNU tar sizes the file from the map's last entry rather than from the
        // recorded real size, so a file ending in a hole needs an empty segment
        // at its end, as GNU tar itself writes.
        let reach = self.segments.last().map_or(0, |last| last.offset + last.length);
        if reach < real_size {
            self.segments.push(Segment { offset: real_size, length: 0 });
        }

        Map { segments: self.segments, real_size, in_data: false, stored: 0 }
    }
}

pub(crate) fn to_data(map: &Map) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(map.segments.len().to_string().as_bytes());
    out.push(b'\n');

    for segment in &map.segments {
        out.extend_from_slice(segment.offset.to_string().as_bytes());
        out.push(b'\n');
        out.extend_from_slice(segment.length.to_string().as_bytes());
        out.push(b'\n');
    }

    out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    out
}

pub(crate) fn worth_it(map: &Map) -> bool { map.stored_size() + to_data(map).len() as u64 + (BLOCK as u64) < map.real_size }

pub(crate) fn from_gnu_header(header: &[u8; BLOCK]) -> Result<(Map, bool)> {
    let real_size = crate::tar::header::parse_numeric(&header[483..495], "gnu sparse real size").unwrap_or(0);

    let mut segments = Vec::new();
    take_segments(&header[386..482], &mut segments)?;

    let map = Map { segments, real_size, in_data: false, stored: 0 };
    Ok((map, header[482] != 0))
}

pub(crate) fn from_gnu_extension(block: &[u8; BLOCK], map: &mut Map) -> Result<bool> {
    take_segments(&block[..504], &mut map.segments)?;
    Ok(block[504] != 0)
}

fn take_segments(area: &[u8], into: &mut Vec<Segment>) -> Result<()> {
    for pair in area.chunks_exact(24) {
        let offset = crate::tar::header::parse_numeric(&pair[..12], "gnu sparse offset").unwrap_or(0);
        let length = crate::tar::header::parse_numeric(&pair[12..24], "gnu sparse length").unwrap_or(0);
        if offset == 0 && length == 0 {
            break;
        }
        into.push(Segment { offset, length });
    }
    Ok(())
}

pub(crate) fn expand(map: &Map, stored: &[u8]) -> Result<Vec<u8>> {
    map.validate()?;

    let mut out = room_for(map.real_size, "sparse entry")?;
    let mut at = 0usize;

    for segment in &map.segments {
        let length = segment.length as usize;
        if at + length > stored.len() {
            return Err(Error::malformed("tar sparse data is shorter than its map declares"));
        }
        let start = segment.offset as usize;
        out[start..start + length].copy_from_slice(&stored[at..at + length]);
        at += length;
    }

    Ok(out)
}
