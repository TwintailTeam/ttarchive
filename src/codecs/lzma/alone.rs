use std::io::{Read, Write};

use crate::codecs::lzma::decode::{LzmaDecoder, Properties};
use crate::codecs::lzma::encode;
use crate::utils::error::{Error, Result};

pub const HEADER_LEN: usize = 13;

const UNKNOWN_SIZE: u64 = u64::MAX;

pub fn reader<R: Read>(mut input: R) -> Result<LzmaDecoder<R>> {
    let mut header = [0u8; HEADER_LEN];
    input.read_exact(&mut header).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed("lzma stream is too short to hold its header") } else { Error::Io(e) })?;

    let properties = Properties::from_bytes([header[0], header[1], header[2], header[3], header[4]])?;

    let size = u64::from_le_bytes([header[5], header[6], header[7], header[8], header[9], header[10], header[11], header[12]]);
    let expected = if size == UNKNOWN_SIZE { None } else { Some(size) };

    LzmaDecoder::new(input, properties, expected)
}

pub fn decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    reader(data)?.read_to_end(&mut out)?;
    Ok(out)
}

pub fn is_alone(prefix: &[u8]) -> bool {
    if prefix.len() < 5 {
        return false;
    }
    if prefix[0] >= 9 * 5 * 5 {
        return false;
    }
    let dict = u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]);
    (1 << 12..=1 << 30).contains(&dict)
}

const DEFAULT_PROPS: Properties = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 23 };

pub fn compress(data: &[u8], depth: usize) -> Result<Vec<u8>> { compress_at(data, depth, crate::codecs::Level::Default) }

pub struct Writer<W: Write> {
    coder: encode::RangeEncoder<W>,
    encoder: encode::Encoder,
    finder: encode::Finder,
    window: encode::Sliding,
    props: Properties,
    at: usize,
    threads: usize,
}

impl<W: Write> Writer<W> {
    pub fn new(mut out: W, depth: usize, level: crate::codecs::Level) -> Result<Self> {
        let dict = encode::dictionary_at(usize::MAX, level);
        let props = Properties::from_byte(encode::properties_byte(DEFAULT_PROPS), dict)?;

        out.write_all(&[encode::properties_byte(props)])?;
        out.write_all(&props.dict_size.to_le_bytes())?;
        out.write_all(&UNKNOWN_SIZE.to_le_bytes())?;

        let window = dict as usize;

        Ok(Writer { coder: encode::RangeEncoder::new(out), encoder: encode::Encoder::new(props), finder: encode::Finder::new(usize::MAX, window, depth), window: encode::Sliding::new(window + encode::MATCH_MAX_LEN as usize), props, at: 0, threads: 1 })
    }

    /// Use up to `threads` threads, this one included.
    ///
    /// A raw LZMA stream cannot be cut into pieces, so the threads share
    /// the search for matches instead and the stream is coded here, with
    /// what they find; see [`encode::Encoder::encode_span_on`]. The stream
    /// is the same bytes for any number of them.
    pub fn on_threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    /// Give up, with [`Error::Cancelled`](crate::utils::error::Error::Cancelled),
    /// once `flag` is raised.
    pub(crate) fn stopping_on(mut self, flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.encoder.stop_on(flag);
        self
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        self.window.push(bytes);
        self.drain(false)
    }

    pub fn finish(mut self) -> Result<W> {
        self.drain(true)?;
        let at = self.at;
        self.encoder.encode_end_marker(at, &mut self.coder)?;
        self.coder.finish()
    }

    fn drain(&mut self, last: bool) -> Result<()> {
        // A match cannot run on past the end of a span, so the spans are
        // long: each end costs a match cut in two.
        const CHUNK: usize = 1 << 20;
        let reserve = if last { 0 } else { encode::MATCH_MAX_LEN as usize + 1 };

        loop {
            let usable = (self.window.end() - self.at).saturating_sub(reserve);
            if usable == 0 || (!last && usable < CHUNK) {
                break;
            }

            let end = self.at + usable.min(CHUNK);
            let Writer { coder, encoder, finder, window, at, threads, .. } = self;
            encoder.encode_span_on(&window.feed(), *at, end, finder, coder, *threads)?;
            *at = end;
        }

        self.window.retain(self.at, self.props.dict_size as usize + encode::MATCH_MAX_LEN as usize);
        Ok(())
    }
}

pub fn compress_at(data: &[u8], depth: usize, level: crate::codecs::Level) -> Result<Vec<u8>> { compress_on(data, depth, level, 1) }

/// [`compress_at`] on up to `threads` threads, which share the search for
/// matches. The stream is the same bytes for any number of them.
pub fn compress_on(data: &[u8], depth: usize, level: crate::codecs::Level, threads: usize) -> Result<Vec<u8>> { compress_unless(data, depth, level, threads, None) }

/// [`compress_on`], given up once `stop` is raised.
pub(crate) fn compress_unless(data: &[u8], depth: usize, level: crate::codecs::Level, threads: usize, stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>) -> Result<Vec<u8>> {
    let dict = encode::dictionary_at(data.len(), level);
    let properties = Properties::from_byte(encode::properties_byte(DEFAULT_PROPS), dict)?;

    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    out.push(encode::properties_byte(properties));
    out.extend_from_slice(&properties.dict_size.to_le_bytes());
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());

    let mut encoder = encode::Encoder::new(properties);
    if let Some(flag) = stop {
        encoder.stop_on(flag);
    }
    let mut finder = encode::Finder::new(data.len(), properties.dict_size as usize, depth);
    let mut coder = encode::RangeEncoder::new(out);
    encoder.encode_span_on(&encode::Feed::whole(data), 0, data.len(), &mut finder, &mut coder, threads)?;
    coder.finish()
}
