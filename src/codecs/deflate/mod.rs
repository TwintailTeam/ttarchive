pub(crate) mod bitwriter;
pub mod compress;
pub(crate) mod huffman;
pub mod inflate;
pub(crate) mod lz77;

pub use compress::{DeflateEncoder, compress, compress_chunk, compress_chunk_after};
pub use inflate::{InflateReader, decompress};
