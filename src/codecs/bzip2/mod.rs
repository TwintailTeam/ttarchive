pub(crate) mod crc;
pub mod decode;
pub mod encode;

pub(crate) use decode::readers_within;
pub use decode::{Bzip2Reader, decompress};
pub use encode::{Bzip2Encoder, compress};
