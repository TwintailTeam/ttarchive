use std::io::Read;

use crate::codecs::bcj;
use crate::codecs::bcj::bcj2::Bcj2Decoder;
use crate::codecs::lzma::lzma2::{Lzma2Decoder, dictionary_size};
use crate::codecs::lzma::{LzmaDecoder, Properties};
use crate::codecs::ppmd;
use crate::codecs::{bzip2, deflate};
use crate::crypto::Password;
use crate::crypto::sevenz_aes::{self, CbcDecryptReader};
use crate::sevenz::folder::{Coder, Folder};
use crate::sevenz::spec::Codec;
use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::io::Limited;
use crate::utils::limits::MemoryLimit;

pub type Stream<'a> = Box<dyn Read + Send + 'a>;

/// What decoding a folder may draw on.
#[derive(Clone, Copy, Default)]
pub struct Context<'a> {
    /// The password, for a folder that is encrypted.
    pub password: Option<&'a Password>,

    /// The most memory a coder's dictionary or model may ask for.
    pub limit: MemoryLimit,

    /// Keys already derived from the password, so that folders sharing a
    /// salt share the work. When set, its password is the one used.
    pub keys: Option<&'a sevenz_aes::Keys>,
}

pub fn decoder<'a>(folder: &Folder, packed: Vec<Stream<'a>>, password: Option<&Password>) -> Result<Stream<'a>> { decoder_within(folder, packed, &Context { password, ..Context::default() }) }

/// Build the reader for a folder, refusing a coder that asks for more
/// memory than `context` allows before anything is set aside for it.
pub fn decoder_within<'a>(folder: &Folder, packed: Vec<Stream<'a>>, context: &Context<'_>) -> Result<Stream<'a>> {
    if packed.len() != folder.packed_indices.len() {
        return Err(Error::malformed(format!("7z folder takes {} packed streams but {} were opened", folder.packed_indices.len(), packed.len())));
    }

    let mut slots: Vec<Option<Stream<'a>>> = packed.into_iter().map(Some).collect();
    build(folder, folder.main_out_stream()?, &mut slots, 0, context)
}

fn build<'a>(folder: &Folder, out_index: usize, slots: &mut Vec<Option<Stream<'a>>>, depth: usize, context: &Context<'_>) -> Result<Stream<'a>> {
    if depth > folder.coders.len() {
        return Err(Error::malformed("7z folder binds its coders into a cycle"));
    }

    let coder_index = folder.coder_of_out_stream(out_index)?;
    let coder = &folder.coders[coder_index];
    if coder.out_streams != 1 {
        return Err(Error::Unsupported(Unsupported::Other("a 7z coder with more than one output stream, which no released 7-Zip writes")));
    }

    let first_in = folder.first_in_stream_of(coder_index);
    let mut inputs = Vec::with_capacity(coder.in_streams);
    for stream in first_in..first_in + coder.in_streams {
        inputs.push(match folder.bind_pair_for_in_stream(stream) {
            Some(pair) => build(folder, pair.out_index, slots, depth + 1, context)?,
            None => {
                let slot = folder.packed_stream_at(stream).ok_or_else(|| Error::malformed("7z folder leaves a coder input unconnected"))?;
                slots.get_mut(slot).and_then(Option::take).ok_or_else(|| Error::malformed("7z folder takes the same packed stream twice"))?
            }
        });
    }

    let size = *folder.unpack_sizes.get(out_index).ok_or_else(|| Error::malformed("7z folder is missing a coder's unpacked size"))?;
    coder_reader(coder, inputs, size, context)
}

fn coder_reader<'a>(coder: &Coder, inputs: Vec<Stream<'a>>, size: u64, context: &Context<'_>) -> Result<Stream<'a>> {
    let Context { password, limit, keys } = *context;

    let single = |mut inputs: Vec<Stream<'a>>| -> Result<Stream<'a>> {
        match inputs.len() {
            1 => Ok(inputs.pop().expect("one input")),
            other => Err(Error::malformed(format!("7z {} coder takes {other} inputs, not one", coder.codec.name()))),
        }
    };

    match coder.codec {
        Codec::Foreign => Err(Codec::from_id(coder.id).err().unwrap_or(Error::Unsupported(Unsupported::Other("a 7z folder packed with a coder this build does not know")))),
        Codec::Copy => Ok(Box::new(Limited::new(single(inputs)?, size))),
        Codec::Lzma => {
            let props: [u8; 5] = coder.properties[..].try_into().map_err(|_| Error::malformed(format!("7z LZMA coder carries {} property bytes; the format has 5", coder.properties.len())))?;
            let properties = Properties::from_bytes(props)?;
            limit.allow(properties.dict_size as u64, "an LZMA dictionary")?;
            Ok(Box::new(LzmaDecoder::new(single(inputs)?, properties, Some(size))?))
        }
        Codec::Lzma2 => {
            let byte = *coder.properties.first().ok_or_else(|| Error::malformed("7z LZMA2 coder carries no dictionary size"))?;
            let dictionary = dictionary_size(byte)?;
            limit.allow(dictionary as u64, "an LZMA2 dictionary")?;
            Ok(Box::new(Limited::new(Lzma2Decoder::new(single(inputs)?, dictionary), size)))
        }
        Codec::Ppmd => {
            if let [_, memory @ ..] = &coder.properties[..]
                && let Ok(memory) = <[u8; 4]>::try_from(memory)
            {
                limit.allow(u32::from_le_bytes(memory) as u64, "a PPMd model")?;
            }
            Ok(Box::new(ppmd::h::from_properties(single(inputs)?, &coder.properties, size)?))
        }
        Codec::Bzip2 => Ok(Box::new(Limited::new(bzip2::Bzip2Reader::new(single(inputs)?), size))),
        Codec::Deflate => Ok(Box::new(Limited::new(deflate::InflateReader::new(single(inputs)?), size))),
        Codec::Deflate64 => Ok(Box::new(Limited::new(deflate::InflateReader::deflate64(single(inputs)?), size))),
        Codec::Delta => Ok(Box::new(Filtered::new(single(inputs)?, bcj::DELTA, coder.properties.clone(), size)?)),
        Codec::Swap(width) => Ok(Box::new(Filtered::new(single(inputs)?, if width == 2 { bcj::SWAP2 } else { bcj::SWAP4 }, Vec::new(), size)?)),
        Codec::Branch(branch) => Ok(Box::new(Filtered::new(single(inputs)?, branch.xz_filter_id(), coder.properties.clone(), size)?)),
        Codec::Bcj2 => {
            if inputs.len() != 4 {
                return Err(Error::malformed(format!("7z BCJ2 coder takes {} inputs, not four", inputs.len())));
            }
            let mut inputs = inputs.into_iter();
            let (main, call, jump, range) = (inputs.next(), inputs.next(), inputs.next(), inputs.next());
            let four = main.zip(call).zip(jump).zip(range).expect("four inputs");
            let (((main, call), jump), range) = four;
            Ok(Box::new(Bcj2Decoder::new(main, call, jump, range, size)?))
        }
        Codec::Aes256Sha256 => {
            let properties = sevenz_aes::Properties::parse(&coder.properties)?;
            let reader = match (keys, password) {
                (Some(keys), _) => CbcDecryptReader::new(single(inputs)?, &keys.key(&properties), properties.iv)?,
                (None, Some(password)) => {
                    let key = crate::crypto::Secret::new(properties.key(password));
                    CbcDecryptReader::new(single(inputs)?, &key[..], properties.iv)?
                }
                (None, None) => return Err(Error::PasswordRequired { entry: "a 7z folder".into() }),
            };
            Ok(Box::new(Limited::new(reader, size)))
        }
    }
}

const FILTER_CHUNK: usize = 64 * 1024;

struct Filtered<R> {
    inner: R,
    converter: bcj::Converter,
    hint: u64,
    pending: Vec<u8>,
    ready: Vec<u8>,
    at: usize,
    produced: u64,
    drained: bool,
}

impl<R: Read> Filtered<R> {
    fn new(inner: R, filter: u64, properties: Vec<u8>, hint: u64) -> Result<Self> {
        let converter = bcj::Converter::decode(filter, &properties)?;
        Ok(Filtered { inner, converter, hint, pending: Vec::with_capacity(FILTER_CHUNK), ready: Vec::new(), at: 0, produced: 0, drained: false })
    }

    fn fill(&mut self) -> std::io::Result<()> {
        let mut buffer = [0u8; 8192];
        let wanted = FILTER_CHUNK.saturating_sub(self.pending.len()).max(1);
        let mut taken = 0usize;

        while taken < wanted {
            let room = (wanted - taken).min(buffer.len());
            match self.inner.read(&mut buffer[..room])? {
                0 => {
                    self.drained = true;
                    break;
                }
                n => {
                    self.pending.extend_from_slice(&buffer[..n]);
                    taken += n;
                }
            }
        }

        let done = self.converter.convert(&mut self.pending, self.drained)?;
        self.ready.clear();
        self.ready.extend_from_slice(&self.pending[..done]);
        self.pending.drain(..done);
        self.at = 0;
        self.produced += done as u64;

        if self.drained && self.produced != self.hint {
            return Err(Error::malformed(format!("7z filtered folder decoded to {} bytes, not the {} it declares", self.produced, self.hint)).into());
        }
        Ok(())
    }
}

impl<R: Read> Read for Filtered<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        while self.at == self.ready.len() {
            if self.drained {
                return Ok(0);
            }
            self.fill()?;
        }

        let take = (self.ready.len() - self.at).min(buf.len());
        buf[..take].copy_from_slice(&self.ready[self.at..self.at + take]);
        self.at += take;
        Ok(take)
    }
}
