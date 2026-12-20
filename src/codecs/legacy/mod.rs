pub(crate) mod bits;
pub(crate) mod implode;
pub(crate) mod reduce;
pub(crate) mod shrink;

use crate::codecs::Method;
use crate::utils::error::Result;

pub fn decompress(method: Method, data: &[u8], flags: u16, size_hint: usize) -> Result<Vec<u8>> { decode(method, data, flags, usize::MAX, size_hint) }

/// Decode an entry known to hold exactly `expected` bytes, and stop there.
///
/// None of these methods marks its own end: the decoder runs until the bits
/// give out, and the last byte's padding can decode to more. The entry's
/// recorded size is what ends it, as it is for unzip and 7-Zip.
pub fn decompress_exact(method: Method, data: &[u8], flags: u16, expected: u64) -> Result<Vec<u8>> {
    let cap = usize::try_from(expected).map_err(|_| crate::utils::error::Error::malformed(format!("a legacy entry claims {expected} bytes, more than this build can address")))?;
    decode(method, data, flags, cap, crate::utils::limits::prealloc(expected))
}

fn decode(method: Method, data: &[u8], flags: u16, cap: usize, size_hint: usize) -> Result<Vec<u8>> {
    match method {
        Method::Shrink => shrink::decompress(data, cap, size_hint),
        Method::Reduce(factor) => reduce::decompress(data, factor as u16 + 1, cap, size_hint),
        Method::Implode => implode::decompress(data, flags, cap, size_hint),
        other => Err(crate::utils::error::Error::malformed(format!("method {} is not a legacy method", other.code()))),
    }
}
