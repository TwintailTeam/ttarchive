pub mod bcj;
pub mod bzip2;
pub mod compress;
pub mod deflate;
pub mod gzip;
pub mod legacy;
pub(crate) mod lengths;
pub mod lzip;
pub mod lzma;
pub mod ppmd;
pub(crate) mod sliding;
pub mod store;
pub mod xz;
pub mod zstd;

use std::io::{Read, Write};

use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::limits;
use crate::zip::spec::version;

/// A compression method, identified by its ZIP method number.
///
/// Every variant can be read. [`Method::can_encode`] reports which can also be
/// written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Method {
    /// Stored uncompressed.
    Store,
    /// PKWARE Shrink. Read only.
    Shrink,
    /// PKWARE Reduce, at one of four factors. Read only.
    Reduce(u8),
    /// PKWARE Implode. Read only.
    Implode,
    /// Deflate. The default.
    #[default]
    Deflate,
    /// Deflate64. Read only.
    Deflate64,
    /// bzip2.
    Bzip2,
    /// Raw LZMA. Read only.
    Lzma,
    /// Zstandard. Read only.
    Zstd,
    /// PPMd variant I.
    Ppmd,
    /// xz. Read only.
    Xz,
}

impl Method {
    /// The method a ZIP method number identifies.
    pub fn from_code(code: u16) -> Result<Self> {
        match code {
            0 => Ok(Method::Store),
            1 => Ok(Method::Shrink),
            2..=5 => Ok(Method::Reduce((code - 1) as u8)),
            6 => Ok(Method::Implode),
            8 => Ok(Method::Deflate),
            9 => Ok(Method::Deflate64),
            12 => Ok(Method::Bzip2),
            14 => Ok(Method::Lzma),
            93 => Ok(Method::Zstd),
            95 => Ok(Method::Xz),
            98 => Ok(Method::Ppmd),
            other => Err(Error::Unsupported(Unsupported::CompressionMethod(other))),
        }
    }

    /// The ZIP method number for this method.
    pub fn code(self) -> u16 {
        match self {
            Method::Store => 0,
            Method::Shrink => 1,
            Method::Reduce(factor) => factor as u16 + 1,
            Method::Implode => 6,
            Method::Deflate => 8,
            Method::Deflate64 => 9,
            Method::Bzip2 => 12,
            Method::Lzma => 14,
            Method::Zstd => 93,
            Method::Xz => 95,
            Method::Ppmd => 98,
        }
    }

    /// The ZIP version a reader needs to handle this method.
    pub fn version_needed(self) -> u16 {
        match self {
            Method::Store => 10,
            Method::Shrink | Method::Reduce(_) => 10,
            Method::Implode => 10,
            Method::Deflate | Method::Deflate64 => 20,
            Method::Bzip2 => version::BZIP2,
            Method::Lzma | Method::Xz | Method::Zstd | Method::Ppmd => version::LZMA,
        }
    }

    /// Whether this build can write this method, not just read it.
    pub fn can_encode(self) -> bool { matches!(self, Method::Store | Method::Deflate | Method::Bzip2 | Method::Ppmd) }
}

/// How much effort compression spends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Level {
    /// Store the bytes uncompressed.
    None,
    /// Compress quickly, accepting a larger archive.
    Fast,
    /// A balance of speed and size. The default.
    #[default]
    Default,
    /// Compress as much as this build can, regardless of time.
    Best,
}

impl Level {
    /// How far the LZMA match finders search for a longer match.
    ///
    /// `Best` searches no deeper than `Default`, matching the reference
    /// encoder, whose highest preset raises only the dictionary size. Searching
    /// deeper than this makes output larger on some inputs rather than smaller.
    pub fn search_depth(self) -> usize {
        match self {
            Level::None | Level::Fast => 8,
            Level::Default | Level::Best => 32,
        }
    }

    /// How far the zstd match finder searches for a longer match.
    ///
    /// Unlike LZMA, zstd keeps improving with a deeper search, so `Best`
    /// searches further here than [`Level::search_depth`] allows.
    pub fn zstd_search_depth(self) -> usize {
        match self {
            Level::None | Level::Fast => 8,
            Level::Default => 32,
            Level::Best => 128,
        }
    }

    /// The bzip2 block size for this level, in hundreds of kilobytes.
    pub fn bzip2_block_size(self) -> u8 {
        match self {
            Level::None | Level::Fast => 1,
            Level::Default | Level::Best => 9,
        }
    }

    /// The PPMd model order and sub-allocator size a 7z folder uses at this
    /// level, matching 7-Zip's own `-mx` presets.
    pub fn ppmd_model(self) -> (u32, u32) {
        match self {
            Level::None | Level::Fast => (4, 1 << 20),
            Level::Default => (6, 1 << 24),
            Level::Best => (32, 1 << 28),
        }
    }

    /// The PPMd model order, sub-allocator size in mebibytes and restore
    /// method a ZIP entry uses at this level, matching 7-Zip's own `-mx`
    /// presets.
    pub fn ppmd_zip_model(self) -> (u32, u32, u32) {
        match self {
            Level::None | Level::Fast => (4, 1, 0),
            Level::Default => (8, 16, 0),
            Level::Best => (12, 256, 1),
        }
    }

    /// The bits a ZIP entry's flags use to record this level.
    pub fn gp_flag_bits(self) -> u16 {
        match self {
            Level::Best => 0b010,
            Level::Default => 0b000,
            Level::Fast => 0b100,
            Level::None => 0b110,
        }
    }
}

pub fn decoder<'a, R: Read + 'a>(method: Method, input: R, uncompressed_size: u64, flags: u16) -> Result<Box<dyn Read + 'a>> { decoder_within(method, input, uncompressed_size, flags, limits::MemoryLimit::default()) }

/// A decoder for one ZIP entry that sets aside no more than `limit` on the
/// entry's say-so.
pub fn decoder_within<'a, R: Read + 'a>(method: Method, input: R, uncompressed_size: u64, flags: u16, limit: limits::MemoryLimit) -> Result<Box<dyn Read + 'a>> {
    Ok(match method {
        Method::Store => Box::new(input),
        Method::Deflate => Box::new(deflate::InflateReader::new(input)),
        Method::Deflate64 => Box::new(deflate::InflateReader::deflate64(input)),
        Method::Bzip2 => Box::new(bzip2::Bzip2Reader::new(input)),
        Method::Lzma => {
            let reader = lzma::reader(input, Some(uncompressed_size))?;
            limit.allow(reader.dictionary_size() as u64, "the dictionary an LZMA entry declares")?;
            Box::new(reader)
        }
        Method::Zstd => {
            let reader = zstd::Reader::new(input, uncompressed_size);
            Box::new(match limit.bytes() {
                Some(bytes) => reader.limit_window(bytes),
                None => reader,
            })
        }
        Method::Xz => {
            let reader = xz::Reader::new(input, uncompressed_size);
            Box::new(match limit.bytes() {
                Some(bytes) => reader.limit_dictionary(bytes),
                None => reader,
            })
        }
        Method::Ppmd => Box::new(ppmd::i::Reader::new(input, uncompressed_size).within(limit)),
        Method::Shrink | Method::Reduce(_) | Method::Implode => Box::new(legacy::Reader::exact(method, input, flags, uncompressed_size)?),
    })
}

pub fn encoder<'a, W: Write + 'a>(method: Method, output: W, level: Level) -> Result<Box<dyn Encoder + 'a>> { encoder_sized(method, output, level, None, 1) }

pub fn encoder_sized<'a, W: Write + 'a>(method: Method, output: W, level: Level, expected_size: Option<u64>, threads: usize) -> Result<Box<dyn Encoder + 'a>> {
    match method {
        Method::Store => Ok(Box::new(store::StoreEncoder::new(output))),
        Method::Deflate => Ok(Box::new(deflate::DeflateEncoder::new(output, level))),
        Method::Bzip2 => Ok(Box::new(bzip2::Bzip2Encoder::with_threads(output, level.bzip2_block_size(), threads))),
        Method::Ppmd => {
            let (order, memory_mb, restore) = level.ppmd_zip_model();
            let memory_mb = match expected_size {
                Some(size) => ppmd::fit_model(memory_mb << 20, 1 << 20, size) >> 20,
                None => memory_mb,
            };
            Ok(Box::new(ppmd::i::Writer::new(output, order, memory_mb, restore)?))
        }
        other => Err(Error::Unsupported(Unsupported::CompressionMethod(other.code()))),
    }
}

pub trait Encoder: Write {
    fn finish(self: Box<Self>) -> Result<u64>;
}
