use std::io::{Read, Write};

use crate::codecs::lzma::decode::{LzmaCore, Properties, Stop};
use crate::codecs::lzma::encode::{Encoder, Finder, MATCH_MAX_LEN, RangeEncoder, Sliding, properties_byte};
use crate::codecs::lzma::range::RangeDecoder;
use crate::codecs::lzma::window::Window;
use crate::utils::error::{Error, Result};

const CONTROL_END: u8 = 0x00;
const CONTROL_STORED_RESET: u8 = 0x01;
const CONTROL_STORED: u8 = 0x02;

const MAX_LC_LP: u32 = 4;

pub fn dictionary_size(byte: u8) -> Result<u32> {
    if byte > 40 {
        return Err(Error::malformed(format!("invalid lzma2 dictionary size byte {byte}")));
    }
    if byte == 40 {
        return Ok(u32::MAX);
    }
    let base = 2 | (byte as u32 & 1);
    Ok(base << (byte as u32 / 2 + 11))
}

pub struct Lzma2Decoder<R> {
    inner: R,
    core: Option<LzmaCore>,
    window: Window,
    props: Option<Properties>,
    dict_size: u32,
    started: bool,
    after_stored: bool,
    finished: bool,
    failed: bool,
    spare: Box<[u8]>,
}

impl<R: Read> Lzma2Decoder<R> {
    pub fn new(inner: R, dict_size: u32) -> Self { Lzma2Decoder { inner, core: None, window: Window::new(dict_size as usize), props: None, dict_size, started: false, after_stored: false, finished: false, failed: false, spare: Vec::new().into_boxed_slice() } }

    pub fn into_inner(self) -> R { self.inner }

    /// The dictionary the stream was opened with, in bytes.
    ///
    /// Nothing is set aside for it up front: the window grows with what is
    /// decoded, so this is the most the decoder will come to hold, not what it
    /// holds now.
    pub fn dictionary_size(&self) -> u32 { self.dict_size }

    fn byte(&mut self) -> Result<Option<u8>> {
        let mut b = [0u8; 1];
        match self.inner.read(&mut b) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(b[0])),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => self.byte(),
            Err(e) => Err(Error::from(e)),
        }
    }

    fn u16be(&mut self) -> Result<u32> {
        let high = self.byte()?.ok_or_else(|| Error::malformed("truncated lzma2 chunk header"))?;
        let low = self.byte()?.ok_or_else(|| Error::malformed("truncated lzma2 chunk header"))?;
        Ok(((high as u32) << 8) | low as u32)
    }

    fn chunk(&mut self) -> Result<()> {
        let Some(control) = self.byte()? else {
            return Err(Error::malformed("lzma2 stream ends without the zero byte that closes it"));
        };

        if control == CONTROL_END {
            self.finished = true;
            return Ok(());
        }

        if control == CONTROL_STORED || control == CONTROL_STORED_RESET {
            if control == CONTROL_STORED_RESET {
                self.window.reset_dictionary();
                self.started = true;
                self.core = None;
                self.props = None;
            } else if !self.started {
                return Err(Error::malformed("lzma2 stream begins with a chunk that does not reset the dictionary"));
            }

            let len = self.u16be()? as usize + 1;
            self.window.extend_from_reader(&mut self.inner, len).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed("lzma2 stored chunk runs past the end of the stream") } else { Error::from(e) })?;
            self.after_stored = true;
            return Ok(());
        }

        if control < 0x80 {
            return Err(Error::malformed(format!("invalid lzma2 control byte {control:#04x}")));
        }

        let reset = (control >> 5) & 0x3;
        let unpacked = (((control as u64) & 0x1f) << 16) + self.u16be()? as u64 + 1;
        let packed = self.u16be()? as u64 + 1;

        if reset >= 2 {
            let byte = self.byte()?.ok_or_else(|| Error::malformed("lzma2 chunk claims properties but has none"))?;
            let props = Properties::from_byte(byte, self.dict_size)?;
            if props.lc + props.lp > MAX_LC_LP {
                return Err(Error::malformed(format!("lzma2 chunk sets lc={} and lp={}; together they may not pass {MAX_LC_LP}", props.lc, props.lp)));
            }
            self.props = Some(props);
        }
        let props = self.props.ok_or_else(|| Error::malformed("lzma2 chunk uses properties that were never sent"))?;

        if reset == 3 {
            self.window.reset_dictionary();
        }
        if self.after_stored && reset == 0 && self.core.is_none() {
            return Err(Error::malformed("lzma2 chunk continues a state that no earlier chunk established"));
        }
        self.after_stored = false;

        if reset >= 1 || self.core.is_none() {
            match &mut self.core {
                Some(core) => core.reset(props),
                none => *none = Some(LzmaCore::new(props)),
            }
        }
        if !self.started {
            if reset != 3 {
                return Err(Error::malformed("lzma2 stream begins with a chunk that does not reset the dictionary"));
            }
            self.started = true;
        }

        let limit = self.window.total() + unpacked;
        let mut section = (&mut self.inner).take(packed);
        let spare = std::mem::take(&mut self.spare);
        let mut rc = RangeDecoder::with_buffer(&mut section, spare)?;
        if !rc.starts_clean() {
            self.spare = rc.into_buffer();
            return Err(Error::malformed("lzma2 chunk does not open with the zero byte every range coder writes first"));
        }
        let core = self.core.as_mut().expect("core was just created");

        let outcome = core.decode(&mut rc, &mut self.window, limit, limit);
        let spent = rc.consumed() as u64;
        let settled = rc.is_settled();
        self.spare = rc.into_buffer();

        if outcome? == Stop::Marker {
            return Err(Error::malformed("lzma2 chunk holds an end marker; lzma2 ends its chunks by size alone"));
        }
        if spent != packed || !settled {
            return Err(Error::malformed(format!("lzma2 chunk declares {packed} packed bytes but its data ends after {spent}")));
        }
        Ok(())
    }
}

impl<R: Read> Read for Lzma2Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(Error::malformed("the lzma2 stream already failed and cannot be read further").into());
        }
        while self.window.pending() == 0 && !self.finished {
            self.window.drain();
            if let Err(error) = self.chunk() {
                self.failed = true;
                return Err(error.into());
            }
        }
        Ok(self.window.take(buf))
    }
}

/// The most one chunk may unpack to, and the most it may take up packed:
/// what the 21 and 16 bits its header gives the two sizes can say.
const MAX_UNPACKED: usize = 1 << 21;
const MAX_PACKED: usize = 1 << 16;

/// A chunk is closed once it has packed this much. The encoder is asked
/// between runs of the parser, and one run can add a few kilobytes more, so
/// the gap to [`MAX_PACKED`] is the room for that.
const PACKED_ENOUGH: usize = MAX_PACKED - (1 << 13);

/// The most a chunk that is stored rather than packed may hold.
const MAX_STORED: usize = 1 << 16;

const RESERVE: usize = MATCH_MAX_LEN as usize + 1;

pub struct Writer<W: Write> {
    out: W,
    encoder: Encoder,
    finder: Finder,
    window: Sliding,
    props: Properties,
    props_byte: u8,
    at: usize,
    first: bool,
    fresh_state: bool,
}

impl<W: Write> Writer<W> {
    pub fn new(out: W, props: Properties, depth: usize, expected: usize) -> Self {
        let dict = props.dict_size as usize;

        Writer { out, encoder: Encoder::new(props), finder: Finder::new(expected, dict, depth), window: Sliding::new(dict + MATCH_MAX_LEN as usize), props, props_byte: properties_byte(props), at: 0, first: true, fresh_state: true }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        self.window.push(bytes);
        self.drain(false)
    }

    pub fn finish(mut self) -> Result<W> {
        self.drain(true)?;
        self.out.write_all(&[CONTROL_END])?;
        Ok(self.out)
    }

    /// Write every chunk there is input for.
    ///
    /// A chunk is begun only when all it could hold is there, with the bytes
    /// a match at its very end would be compared against, or when no more is
    /// coming. That way the chunks fall in the same places however the input
    /// was handed over, and a stream pushed in pieces is the stream one push
    /// would have written.
    fn drain(&mut self, last: bool) -> Result<()> {
        loop {
            let available = self.window.end() - self.at;
            if available == 0 || (!last && available < MAX_UNPACKED + RESERVE) {
                break;
            }
            self.chunk(available.min(MAX_UNPACKED))?;
        }

        self.window.retain(self.at, self.props.dict_size as usize + MATCH_MAX_LEN as usize);
        Ok(())
    }

    /// Write one chunk of at most `room` bytes of input: as much as packs
    /// into what a chunk may hold, or, where packing does not shrink it,
    /// the bytes as they are.
    fn chunk(&mut self, room: usize) -> Result<()> {
        let props = self.props;
        let props_byte = self.props_byte;
        let from = self.at;

        let Writer { out, encoder, finder, window, first, fresh_state, .. } = self;
        let feed = window.feed();

        let mut coder = RangeEncoder::new(Vec::new());
        let end = encoder.encode_until(&feed, from, from + room, finder, &mut coder, PACKED_ENOUGH);
        let packed = coder.finish()?;
        let unpacked = end - from;

        if packed.len() <= MAX_PACKED && packed.len() < unpacked {
            let reset: u8 = if *first {
                3
            } else if *fresh_state {
                2
            } else {
                0
            };

            let size = (unpacked - 1) as u32;
            let stored = (packed.len() - 1) as u32;

            let mut header = [0u8; 6];
            header[0] = 0x80 | (reset << 5) | ((size >> 16) as u8);
            header[1] = (size >> 8) as u8;
            header[2] = size as u8;
            header[3] = (stored >> 8) as u8;
            header[4] = stored as u8;
            header[5] = props_byte;

            out.write_all(&header[..if reset >= 2 { 6 } else { 5 }])?;
            out.write_all(&packed)?;
            *fresh_state = false;
            *first = false;
        } else {
            for piece in feed.slice(from, end).chunks(MAX_STORED) {
                let control = if *first { CONTROL_STORED_RESET } else { CONTROL_STORED };
                out.write_all(&[control, ((piece.len() - 1) >> 8) as u8, (piece.len() - 1) as u8])?;
                out.write_all(piece)?;
                *first = false;
            }

            *encoder = Encoder::new(props);
            *fresh_state = true;
        }

        self.at = end;
        Ok(())
    }
}

/// Decode a raw LZMA2 stream whose dictionary size `prop` encodes.
///
/// `prop` is the dictionary-size byte that precedes the stream in formats that
/// store one, as read by [`dictionary_size`]. `expected` sizes the first
/// allocation only; pass zero when the decoded size is unknown.
pub fn decompress(data: &[u8], prop: u8, expected: usize) -> Result<Vec<u8>> {
    let dictionary = dictionary_size(prop)?;
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(expected as u64));
    Lzma2Decoder::new(data, dictionary).read_to_end(&mut out)?;
    Ok(out)
}

pub fn compress(data: &[u8], props: Properties, depth: usize) -> Result<Vec<u8>> {
    let mut writer = Writer::new(Vec::with_capacity(data.len() / 3 + 64), props, depth, data.len());

    // The writer keeps its own copy of what it has yet to pack and of the
    // dictionary behind it. Handed everything at once, it would copy all of
    // it; handed a piece at a time, it lets go of what it is done with.
    for piece in data.chunks(ONE_SHOT_PIECE) {
        writer.push(piece)?;
    }
    writer.finish()
}

const ONE_SHOT_PIECE: usize = 1 << 20;

pub fn dictionary_code(wanted: u32) -> u8 {
    for byte in 0..=40u8 {
        if dictionary_size(byte).is_ok_and(|size| size >= wanted) {
            return byte;
        }
    }
    40
}
