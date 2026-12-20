use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use crate::codecs::bcj;
use crate::codecs::bzip2::Bzip2Encoder;
use crate::codecs::deflate::DeflateEncoder;
use crate::codecs::{Encoder, Level};
use crate::codecs::lzma::Properties;
use crate::codecs::lzma::encode::dictionary_at;
use crate::codecs::lzma::lzma2::{self, dictionary_code};
use crate::crypto::Password;
use crate::crypto::aes::BLOCK_SIZE;
use crate::crypto::sevenz_aes;
use crate::sevenz::number::{put_bits, put_defined_bits, put_number};
use crate::sevenz::spec;
use crate::utils::crc32::Crc32;
use crate::utils::datetime::filetime_from_unix_nanos;
use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::io::COPY_BUF;

pub const DEFAULT_BLOCK_SIZE: u64 = 64 * 1024 * 1024;

const MIN_COMPRESSED_HEADER: usize = 128;

const DEFAULT_CYCLES: u8 = 19;

const AES_ID: &[u8] = &[0x06, 0xF1, 0x07, 0x01];

#[derive(Debug, Clone)]
pub struct Item {
    pub name: String,
    pub mtime: Option<i64>,
    /// The part of `mtime` below a second, in nanoseconds. 7z keeps it to
    /// the nearest 100.
    pub mtime_nanos: u32,
    pub attributes: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub level: Level,

    pub packing: Packing,

    pub filter: Option<Filter>,

    pub block_size: Option<u64>,
    pub compress_header: bool,

    pub password: Option<Password>,

    pub encrypt_header: bool,
}

type Sealed = (Vec<u8>, Option<(Vec<u8>, u64)>);

impl Default for Options {
    fn default() -> Self { Options { level: Level::default(), packing: Packing::default(), filter: None, block_size: Some(DEFAULT_BLOCK_SIZE), compress_header: true, password: None, encrypt_header: false } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Packing {
    Copy,
    #[default]
    Lzma2,
    Deflate,
    Bzip2,
}

impl Packing {
    fn id(self) -> &'static [u8] {
        match self {
            Packing::Copy => &[0x00],
            Packing::Lzma2 => &[0x21],
            Packing::Deflate => &[0x04, 0x01, 0x08],
            Packing::Bzip2 => &[0x04, 0x02, 0x02],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    Delta(u16),
    Branch(spec::Branch),
    /// Reverse the bytes of every 16-bit word, for 16-bit samples and text.
    Swap2,
    /// Reverse the bytes of every 32-bit word.
    Swap4,
}

impl Filter {
    fn id(self) -> &'static [u8] {
        match self {
            Filter::Delta(_) => &[0x03],
            Filter::Swap2 => &[0x02, 0x03, 0x02],
            Filter::Swap4 => &[0x02, 0x03, 0x04],
            Filter::Branch(spec::Branch::X86) => &[0x03, 0x03, 0x01, 0x03],
            Filter::Branch(spec::Branch::Ppc) => &[0x03, 0x03, 0x02, 0x05],
            Filter::Branch(spec::Branch::Ia64) => &[0x03, 0x03, 0x04, 0x01],
            Filter::Branch(spec::Branch::Arm) => &[0x03, 0x03, 0x05, 0x01],
            Filter::Branch(spec::Branch::ArmThumb) => &[0x03, 0x03, 0x07, 0x01],
            Filter::Branch(spec::Branch::Sparc) => &[0x03, 0x03, 0x08, 0x05],
            Filter::Branch(spec::Branch::Arm64) => &[0x0A],
            Filter::Branch(spec::Branch::RiscV) => &[0x0B],
        }
    }

    fn properties(self) -> Vec<u8> {
        match self {
            Filter::Delta(distance) => vec![(distance.saturating_sub(1)) as u8],
            Filter::Branch(_) | Filter::Swap2 | Filter::Swap4 => Vec::new(),
        }
    }

    fn is_valid(self) -> bool {
        match self {
            Filter::Delta(distance) => (1..=256).contains(&distance),
            Filter::Branch(_) | Filter::Swap2 | Filter::Swap4 => true,
        }
    }

    fn converter(self) -> Result<bcj::Converter> {
        match self {
            Filter::Delta(_) => bcj::Converter::encode(bcj::DELTA, &self.properties()),
            Filter::Branch(branch) => bcj::Converter::encode(branch.xz_filter_id(), &[]),
            Filter::Swap2 => bcj::Converter::encode(bcj::SWAP2, &[]),
            Filter::Swap4 => bcj::Converter::encode(bcj::SWAP4, &[]),
        }
    }
}

struct CoderSpec {
    id: &'static [u8],
    properties: Vec<u8>,
}

/// Where a folder's coders leave what they have packed until the writer
/// collects it.
///
/// An encoder owns the thing it writes to, and the archive belongs to the
/// writer, so the two meet here: the encoder fills it during a push and the
/// writer empties it straight after. It never holds more than one push
/// produced.
#[derive(Clone, Default)]
struct Tap(Arc<Mutex<Vec<u8>>>);

impl Tap {
    fn take(&self) -> Vec<u8> { std::mem::take(&mut *self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())) }
}

impl Write for Tap {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

enum Stage {
    Copy(Tap),
    Lzma2(Box<lzma2::Writer<Tap>>),
    Blocks(Cutter),
    Deflate(Box<DeflateEncoder<Tap>>),
    Bzip2(Box<Bzip2Encoder<Tap>>),
    Finished,
}

impl Stage {
    fn push(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Stage::Copy(tap) => tap.write_all(bytes)?,
            Stage::Lzma2(writer) => writer.push(bytes)?,
            Stage::Blocks(cutter) => cutter.push(bytes),
            Stage::Deflate(encoder) => encoder.write_all(bytes)?,
            Stage::Bzip2(encoder) => encoder.write_all(bytes)?,
            Stage::Finished => return Err(Error::malformed("internal: the folder was already finished")),
        }
        Ok(())
    }

    fn finish(self) -> Result<()> {
        match self {
            Stage::Copy(_) | Stage::Blocks(_) | Stage::Finished => {}
            Stage::Lzma2(writer) => drop(writer.finish()?),
            Stage::Deflate(encoder) => drop(Encoder::finish(encoder)?),
            Stage::Bzip2(encoder) => drop(Encoder::finish(encoder)?),
        }
        Ok(())
    }
}

/// One block of a folder's data and how to pack it: the encoder's
/// properties, its search depth, and the length its tables are sized for.
type BlockJob = (Vec<u8>, Properties, usize, usize);

/// A folder's data gathered into the blocks that LZMA2 packs side by side.
///
/// A block is given up only once there is data to follow it, so the last
/// one, whatever its length, is still here when the folder is closed and
/// can be marked as the last.
struct Cutter {
    block: usize,
    filling: Vec<u8>,
    full: Vec<Vec<u8>>,
    props: Properties,
    depth: usize,
    expected: usize,
}

impl Cutter {
    fn push(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.filling.len() == self.block {
                self.full.push(std::mem::take(&mut self.filling));
            }

            let take = bytes.len().min(self.block - self.filling.len());
            self.filling.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
        }
    }

    fn job(&self, block: Vec<u8>) -> BlockJob { (block, self.props, self.depth, self.expected) }
}

/// The threads that pack blocks, shared by every folder of the archive,
/// and the folders whose blocks they still hold.
///
/// A folder is closed, as far as its data goes, when its last block is
/// handed over, and the next folder's blocks follow straight on, so the
/// threads stay at work across the join. What they pack comes back in the
/// order it went in. Each piece belongs to the oldest folder that is not
/// yet whole, and the piece marked as a folder's last completes it.
struct Shared {
    crew: lzma2::Crew<BlockJob>,
    /// For each block that is out, whether it is the last of its folder.
    routes: VecDeque<bool>,
    closing: VecDeque<OpenFolder>,
    done: Vec<Vec<u8>>,
}

/// How much is gathered before a filter is run over it. A filter converts
/// whole instructions, so it is handed enough at a time to find them.
const FILTER_CHUNK: usize = 64 * 1024;

struct Filtering {
    converter: bcj::Converter,
    pending: Vec<u8>,
}

/// A folder's coders, fed as the data arrives.
///
/// Nothing here grows with the folder: the filter keeps one chunk, the
/// encoder its dictionary, and the tap what one push packed to.
struct Packer {
    stage: Stage,
    filter: Option<Filtering>,
    tap: Tap,
}

impl Packer {
    fn push(&mut self, bytes: &[u8]) -> Result<()> {
        let Some(filtering) = &mut self.filter else { return self.stage.push(bytes) };

        filtering.pending.extend_from_slice(bytes);
        if filtering.pending.len() >= FILTER_CHUNK {
            let done = filtering.converter.convert(&mut filtering.pending, false)?;
            self.stage.push(&filtering.pending[..done])?;
            filtering.pending.drain(..done);
        }
        Ok(())
    }

    /// Close the coders. Where the folder is packed in blocks, the cutter
    /// that holds what is left of it is handed back.
    fn finish(&mut self) -> Result<Option<Cutter>> {
        if let Some(mut filtering) = self.filter.take() {
            let done = filtering.converter.convert(&mut filtering.pending, true)?;
            self.stage.push(&filtering.pending[..done])?;
        }

        match std::mem::replace(&mut self.stage, Stage::Finished) {
            Stage::Blocks(cutter) => Ok(Some(cutter)),
            stage => stage.finish().map(|()| None),
        }
    }
}

/// The encryption of a folder as it is written.
struct Sealing {
    cipher: sevenz_aes::CbcEncrypt,
    carry: Vec<u8>,
    properties: Vec<u8>,
}

impl OpenFolder {
    fn writer_output(&self) -> Vec<u8> { self.writer.tap.take() }

    /// Write `packed`, which the folder's coders produced, to the archive.
    ///
    /// An encrypted folder is written in whole cipher blocks; what does not
    /// fill one waits for more, and at the end is padded with zeros, which
    /// is how 7z ends an encrypted stream.
    fn store<W: Write>(&mut self, mut packed: Vec<u8>, last: bool, out: &mut W, position: &mut u64) -> Result<()> {
        self.packed += packed.len() as u64;

        if let Some(sealing) = &mut self.sealing {
            sealing.carry.append(&mut packed);
            let mut whole = sealing.carry.len() / BLOCK_SIZE * BLOCK_SIZE;
            if last && (whole < sealing.carry.len() || self.packed == 0) {
                whole += BLOCK_SIZE;
                sealing.carry.resize(whole, 0);
            }

            sealing.cipher.apply(&mut sealing.carry[..whole]);
            packed = sealing.carry.drain(..whole).collect();
        }

        if !packed.is_empty() {
            out.write_all(&packed)?;
            self.stored += packed.len() as u64;
            *position += packed.len() as u64;
        }
        Ok(())
    }

    /// The folder as the header records it, once all of it is written.
    fn record(self) -> FolderRecord {
        let mut coders = self.coders;
        let mut sizes = vec![self.unpack_size; coders.len()];
        if let Some(sealing) = self.sealing {
            coders.insert(0, CoderSpec { id: AES_ID, properties: sealing.properties });
            sizes.insert(0, self.packed);
        }

        FolderRecord { coders, sizes, packed_size: self.stored, substreams: self.substreams }
    }
}

struct FolderRecord {
    coders: Vec<CoderSpec>,
    sizes: Vec<u64>,
    packed_size: u64,
    substreams: Vec<(u64, u32)>,
}

struct FileRecord {
    name: String,
    has_stream: bool,
    is_empty_file: bool,
    is_anti: bool,
    mtime: Option<i64>,
    mtime_nanos: u32,
    attributes: Option<u32>,
}

struct OpenFolder {
    writer: Packer,
    coders: Vec<CoderSpec>,
    unpack_size: u64,
    substreams: Vec<(u64, u32)>,
    sealing: Option<Sealing>,
    packed: u64,
    stored: u64,
}

pub struct SevenZWriter<W: Write + Seek> {
    out: W,
    options: Options,
    position: u64,
    folders: Vec<FolderRecord>,
    files: Vec<FileRecord>,
    open: Option<OpenFolder>,
    keys: Option<(Arc<sevenz_aes::Keys>, Vec<u8>)>,
    threads: usize,
    shared: Option<Shared>,
    cancel: Option<Arc<AtomicBool>>,
}

/// What a writer's folders are packed with, to pack more of them elsewhere.
///
/// Folders do not depend on one another, so several can be packed at once
/// on other threads, each by a writer of its own that keeps its output in
/// memory, and added to the archive in order afterwards. Those writers have
/// to share the archive's settings and its one key, which is what this
/// carries.
#[derive(Clone)]
pub struct Seed {
    options: Options,
    keys: Option<(Arc<sevenz_aes::Keys>, Vec<u8>)>,
    cancel: Option<Arc<AtomicBool>>,
}

impl Seed {
    /// A writer that packs into memory, for [`SevenZWriter::absorb`].
    pub fn writer(&self) -> SevenZWriter<std::io::Cursor<Vec<u8>>> { self.writer_on(1) }

    /// The same, packing each folder on up to `threads` threads; see
    /// [`SevenZWriter::set_threads`].
    pub fn writer_on(&self, threads: usize) -> SevenZWriter<std::io::Cursor<Vec<u8>>> { SevenZWriter { out: std::io::Cursor::new(Vec::new()), options: self.options.clone(), position: 0, folders: Vec::new(), files: Vec::new(), open: None, keys: self.keys.clone(), threads: threads.max(1), shared: None, cancel: self.cancel.clone() } }
}

/// Folders packed apart from the archive they are for, and their entries.
pub struct Fragment {
    packed: Vec<u8>,
    folders: Vec<FolderRecord>,
    files: Vec<FileRecord>,
}

impl SevenZWriter<std::io::Cursor<Vec<u8>>> {
    /// Close what was packed in memory, ready to be added to an archive.
    pub fn into_fragment(mut self) -> Result<Fragment> {
        self.close_folder()?;
        self.settle(true)?;
        Ok(Fragment { packed: self.out.into_inner(), folders: self.folders, files: self.files })
    }
}

impl<W: Write + Seek> SevenZWriter<W> {
    /// What other writers need to pack folders for this archive.
    pub fn seed(&self) -> Seed { Seed { options: self.options.clone(), keys: self.keys.clone(), cancel: self.cancel.clone() } }

    /// Add folders that were packed elsewhere, after everything written so
    /// far. The folder being written, if any, is closed first.
    pub fn absorb(&mut self, fragment: Fragment) -> Result<()> {
        self.close_folder()?;
        self.settle(true)?;
        self.out.write_all(&fragment.packed)?;
        self.position += fragment.packed.len() as u64;
        self.folders.extend(fragment.folders);
        self.files.extend(fragment.files);
        Ok(())
    }

    pub fn new(mut out: W, options: Options) -> Result<Self> {
        if options.encrypt_header && options.password.is_none() {
            return Err(Error::Unsupported(Unsupported::Other("encrypting a 7z header without a password")));
        }
        if options.filter.is_some_and(|filter| !filter.is_valid()) {
            return Err(Error::Unsupported(Unsupported::Other("a delta filter whose distance is not between 1 and 256, which is all the coder can record")));
        }

        // One salt, and so one key, for the whole archive, as 7-Zip writes.
        // Each folder still gets an IV of its own.
        let keys = match options.password.clone() {
            None => None,
            Some(password) => {
                let mut salt = vec![0u8; 8];
                crate::crypto::random::try_fill(&mut salt)?;
                Some((Arc::new(sevenz_aes::Keys::new(password)), salt))
            }
        };

        out.write_all(&[0u8; spec::SIGNATURE_HEADER_LEN])?;
        Ok(SevenZWriter { out, options, position: 0, folders: Vec::new(), files: Vec::new(), open: None, keys, threads: 1, shared: None, cancel: None })
    }

    /// Have the threads that pack blocks give up once `flag` is raised.
    /// Set this before anything is added.
    ///
    /// A block can be hundreds of megabytes, and the thread packing one
    /// would otherwise finish it before anything it was asked to do next.
    /// With the flag raised each stops within a chunk and the call that is
    /// waiting for them returns [`Error::Cancelled`]. The writer does not
    /// look at the flag itself: its caller stops handing it data.
    pub fn set_cancel(&mut self, flag: Arc<AtomicBool>) { self.cancel = Some(flag); }

    /// Pack with up to `threads` threads. Set this before anything is
    /// added.
    ///
    /// Only LZMA2 has a use for them. Its data is cut into blocks of
    /// [`lzma2::block_size`], each of which starts afresh, and the blocks
    /// are packed side by side: those of one large file as much as those of
    /// many folders. The archive is the same bytes whatever is asked for
    /// here. Each thread at work holds a block, what it packs to and an
    /// encoder, and as much again may be waiting to be written in order;
    /// see [`lzma2::BlockWriter`].
    pub fn set_threads(&mut self, threads: usize) { self.threads = threads.max(1); }

    pub fn add_directory(&mut self, item: &Item) { self.files.push(FileRecord { name: item.name.clone(), has_stream: false, is_empty_file: false, is_anti: false, mtime: item.mtime, mtime_nanos: item.mtime_nanos, attributes: item.attributes }); }

    pub fn add_file(&mut self, item: &Item, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            self.record(item, false, true);
            return Ok(());
        }

        self.begin(data.len() as u64)?;
        for piece in data.chunks(COPY_BUF) {
            self.push(piece)?;
        }

        let folder = self.open.as_mut().ok_or_else(|| Error::malformed("internal: no folder to write into"))?;
        folder.unpack_size += data.len() as u64;
        folder.substreams.push((data.len() as u64, crate::utils::crc32::checksum(data)));

        self.record(item, true, false);
        Ok(())
    }

    pub fn add_stream<R: Read>(&mut self, item: &Item, source: &mut R, size: u64) -> Result<()> {
        if size == 0 {
            self.record(item, false, true);
            return Ok(());
        }

        self.begin(size)?;
        let mut buffer = vec![0u8; COPY_BUF];
        let mut crc = Crc32::new();
        let mut done = 0u64;

        while done < size {
            let want = (size - done).min(buffer.len() as u64) as usize;
            let got = source.read(&mut buffer[..want])?;
            if got == 0 {
                break;
            }
            self.push(&buffer[..got])?;
            crc.update(&buffer[..got]);
            done += got as u64;
        }

        if done == 0 {
            self.record(item, false, true);
            return Ok(());
        }

        let folder = self.open.as_mut().ok_or_else(|| Error::malformed("internal: no folder to write into"))?;
        folder.unpack_size += done;
        folder.substreams.push((done, crc.finish()));
        self.record(item, true, false);
        Ok(())
    }

    pub fn add_anti(&mut self, item: &Item) { self.files.push(FileRecord { name: item.name.clone(), has_stream: false, is_empty_file: true, is_anti: true, mtime: item.mtime, mtime_nanos: item.mtime_nanos, attributes: item.attributes }); }

    fn record(&mut self, item: &Item, has_stream: bool, is_empty_file: bool) { self.files.push(FileRecord { name: item.name.clone(), has_stream, is_empty_file, is_anti: false, mtime: item.mtime, mtime_nanos: item.mtime_nanos, attributes: item.attributes }); }

    fn begin(&mut self, size: u64) -> Result<()> {
        let block = self.options.block_size.unwrap_or(0);
        if self.open.as_ref().is_some_and(|open| open.unpack_size >= block) {
            self.close_folder()?;
        }

        if self.open.is_none() {
            let (writer, coders) = self.packer(self.folder_hint(size))?;
            let sealing = match &self.keys {
                None => None,
                Some((keys, salt)) => {
                    let properties = sevenz_aes::Properties::with_salt(DEFAULT_CYCLES, salt.clone())?;
                    let key = keys.key(&properties);
                    let cipher = sevenz_aes::CbcEncrypt::new(&key, properties.iv).ok_or_else(|| Error::malformed("internal: the 7zAES key is not an AES key"))?;
                    Some(Sealing { cipher, carry: Vec::new(), properties: properties.to_bytes() })
                }
            };
            self.open = Some(OpenFolder { writer, coders, unpack_size: 0, substreams: Vec::new(), sealing, packed: 0, stored: 0 });
        }
        Ok(())
    }

    /// Feed the open folder, and write out whatever its coders packed.
    fn push(&mut self, bytes: &[u8]) -> Result<()> {
        let folder = self.open.as_mut().ok_or_else(|| Error::malformed("internal: no folder to write into"))?;
        folder.writer.push(bytes)?;

        if let (Stage::Blocks(cutter), Some(shared)) = (&mut folder.writer.stage, &mut self.shared) {
            for block in std::mem::take(&mut cutter.full) {
                shared.routes.push_back(false);
                shared.crew.hand_over(cutter.job(block), false, &mut shared.done)?;
            }
            return self.settle(false);
        }

        let packed = folder.writer_output();
        folder.store(packed, false, &mut self.out, &mut self.position)
    }

    /// Write what the block threads have finished, in order, and record
    /// each folder whose last block that completes. With `all`, wait until
    /// nothing is left with them.
    fn settle(&mut self, all: bool) -> Result<()> {
        let Some(shared) = &mut self.shared else { return Ok(()) };
        if all {
            shared.crew.wait(&mut shared.done)?;
        }

        for mut packed in std::mem::take(&mut shared.done) {
            let last = shared.routes.pop_front().ok_or_else(|| Error::malformed("internal: a block came back that was never sent"))?;
            let folder = shared.closing.front_mut().or(self.open.as_mut()).ok_or_else(|| Error::malformed("internal: a block came back for no folder"))?;

            if last {
                packed.push(lzma2::END_OF_STREAM);
            }
            folder.store(packed, last, &mut self.out, &mut self.position)?;

            if last {
                let whole = shared.closing.pop_front().ok_or_else(|| Error::malformed("internal: a folder ended that was not closed"))?;
                self.folders.push(whole.record());
            }
        }
        Ok(())
    }

    fn packer(&mut self, hint: usize) -> Result<(Packer, Vec<CoderSpec>)> {
        let packing = if self.options.level == Level::None { Packing::Copy } else { self.options.packing };
        let level = self.options.level;
        let tap = Tap::default();

        let (stage, properties) = match packing {
            Packing::Copy => (Stage::Copy(tap.clone()), Vec::new()),
            Packing::Deflate => (Stage::Deflate(Box::new(DeflateEncoder::new(tap.clone(), level))), Vec::new()),
            Packing::Bzip2 => (Stage::Bzip2(Box::new(Bzip2Encoder::new(tap.clone(), level.bzip2_block_size()))), Vec::new()),
            Packing::Lzma2 => {
                let dictionary = dictionary_at(hint, level);
                let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: dictionary };
                let block = lzma2::block_size(dictionary);

                let stage = if self.threads > 1 {
                    let threads = self.threads;
                    let cancel = self.cancel.clone();
                    let pack = move |(block, props, depth, expected): BlockJob, stop: &AtomicBool| match &cancel {
                        Some(cancel) => lzma2::pack_block(&block, props, depth, expected, &[stop, cancel]),
                        None => lzma2::pack_block(&block, props, depth, expected, &[stop]),
                    };
                    self.shared.get_or_insert_with(|| Shared { crew: lzma2::Crew::new(pack, threads), routes: VecDeque::new(), closing: VecDeque::new(), done: Vec::new() });
                    Stage::Blocks(Cutter { block, filling: Vec::new(), full: Vec::new(), props, depth: level.search_depth(), expected: hint })
                } else {
                    Stage::Lzma2(Box::new(lzma2::Writer::new(tap.clone(), props, level.search_depth(), hint).in_blocks(block)))
                };
                (stage, vec![dictionary_code(dictionary)])
            }
        };

        let mut coders = vec![CoderSpec { id: packing.id(), properties }];
        let filter = match self.options.filter {
            None => None,
            Some(filter) => {
                coders.push(CoderSpec { id: filter.id(), properties: filter.properties() });
                Some(Filtering { converter: filter.converter()?, pending: Vec::with_capacity(FILTER_CHUNK) })
            }
        };

        Ok((Packer { stage, filter, tap }, coders))
    }

    fn folder_hint(&self, first: u64) -> usize {
        let ceiling = usize::MAX as u64;
        first.max(self.options.block_size.unwrap_or(0)).min(ceiling) as usize
    }

    /// End the open folder. One that is packed in blocks is not written out
    /// by this: its last block is handed over and the folder set aside
    /// until [`SevenZWriter::settle`] has all of it.
    fn close_folder(&mut self) -> Result<()> {
        let Some(mut folder) = self.open.take().filter(|open| !open.substreams.is_empty()) else { return Ok(()) };

        match folder.writer.finish()? {
            None => {
                let packed = folder.writer_output();
                folder.store(packed, true, &mut self.out, &mut self.position)?;
                self.folders.push(folder.record());
                Ok(())
            }
            Some(mut cutter) => {
                let shared = self.shared.as_mut().ok_or_else(|| Error::malformed("internal: a folder in blocks with no threads to pack them"))?;
                for block in std::mem::take(&mut cutter.full) {
                    shared.routes.push_back(false);
                    shared.crew.hand_over(cutter.job(block), false, &mut shared.done)?;
                }

                let rest = std::mem::take(&mut cutter.filling);
                shared.routes.push_back(true);
                shared.closing.push_back(folder);
                shared.crew.hand_over(cutter.job(rest), false, &mut shared.done)?;
                self.settle(false)
            }
        }
    }

    fn seal(&self, compressed: Vec<u8>) -> Result<Sealed> {
        let Some((keys, salt)) = &self.keys else { return Ok((compressed, None)) };

        let properties = sevenz_aes::Properties::with_salt(DEFAULT_CYCLES, salt.clone())?;
        let key = keys.key(&properties);
        let plain_len = compressed.len() as u64;
        let sealed = sevenz_aes::cbc_encrypt(&compressed, &key, properties.iv)?;

        Ok((sealed, Some((properties.to_bytes(), plain_len))))
    }

    pub fn finish(mut self) -> Result<W> {
        self.close_folder()?;
        self.settle(true)?;

        let mut header = self.header();
        let wants_encoding = self.options.encrypt_header || (self.options.compress_header && header.len() > MIN_COMPRESSED_HEADER);
        if wants_encoding && !header.is_empty() {
            header = self.encode_header(&header)?;
        }

        let header_offset = self.position;
        self.out.write_all(&header)?;

        let mut signature = [0u8; spec::SIGNATURE_HEADER_LEN];
        signature[..spec::SIGNATURE.len()].copy_from_slice(&spec::SIGNATURE);
        signature[6] = 0;
        signature[7] = 4;
        signature[12..20].copy_from_slice(&header_offset.to_le_bytes());
        signature[20..28].copy_from_slice(&(header.len() as u64).to_le_bytes());
        signature[28..32].copy_from_slice(&crate::utils::crc32::checksum(&header).to_le_bytes());

        let start = crate::utils::crc32::checksum(&signature[12..32]);
        signature[8..12].copy_from_slice(&start.to_le_bytes());

        self.out.seek(SeekFrom::Start(0))?;
        self.out.write_all(&signature)?;
        self.out.flush()?;
        Ok(self.out)
    }

    fn encode_header(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        let dictionary = dictionary_at(plain.len(), self.options.level);
        let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: dictionary };
        let compressed = lzma2::compress(plain, props, self.options.level.search_depth())?;
        let (packed, sealed) = if self.options.encrypt_header { self.seal(compressed)? } else { (compressed, None) };

        let mut coders = vec![CoderSpec { id: Packing::Lzma2.id(), properties: vec![dictionary_code(dictionary)] }];
        let mut sizes = vec![plain.len() as u64];
        if let Some((properties, compressed_len)) = &sealed {
            coders.insert(0, CoderSpec { id: AES_ID, properties: properties.clone() });
            sizes.insert(0, *compressed_len);
        }

        let pack_pos = self.position;
        self.out.write_all(&packed)?;
        self.position += packed.len() as u64;

        let mut out = Vec::with_capacity(64);
        out.push(spec::property::ENCODED_HEADER);

        out.push(spec::property::PACK_INFO);
        put_number(&mut out, pack_pos);
        put_number(&mut out, 1);
        out.push(spec::property::SIZE);
        put_number(&mut out, packed.len() as u64);
        out.push(spec::property::END);

        out.push(spec::property::UNPACK_INFO);
        out.push(spec::property::FOLDER);
        put_number(&mut out, 1);
        out.push(0);
        put_folder(&mut out, &coders);
        out.push(spec::property::CODERS_UNPACK_SIZE);
        for size in &sizes {
            put_number(&mut out, *size);
        }
        out.push(spec::property::CRC);
        out.push(1);
        out.extend_from_slice(&crate::utils::crc32::checksum(plain).to_le_bytes());
        out.push(spec::property::END);

        out.push(spec::property::END);
        Ok(out)
    }

    fn header(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.files.len() * 32);
        out.push(spec::property::HEADER);

        if !self.folders.is_empty() {
            out.push(spec::property::MAIN_STREAMS_INFO);
            self.put_streams_info(&mut out);
        }

        if !self.files.is_empty() {
            out.push(spec::property::FILES_INFO);
            self.put_files_info(&mut out);
        }

        out.push(spec::property::END);
        out
    }

    fn put_streams_info(&self, out: &mut Vec<u8>) {
        out.push(spec::property::PACK_INFO);
        put_number(out, 0);
        put_number(out, self.folders.len() as u64);
        out.push(spec::property::SIZE);
        for folder in &self.folders {
            put_number(out, folder.packed_size);
        }
        out.push(spec::property::END);

        out.push(spec::property::UNPACK_INFO);
        out.push(spec::property::FOLDER);
        put_number(out, self.folders.len() as u64);
        out.push(0);
        for folder in &self.folders {
            put_folder(out, &folder.coders);
        }

        out.push(spec::property::CODERS_UNPACK_SIZE);
        for folder in &self.folders {
            for size in &folder.sizes {
                put_number(out, *size);
            }
        }
        out.push(spec::property::END);

        out.push(spec::property::SUB_STREAMS_INFO);
        out.push(spec::property::NUM_UNPACK_STREAM);
        for folder in &self.folders {
            put_number(out, folder.substreams.len() as u64);
        }

        out.push(spec::property::SIZE);
        for folder in &self.folders {
            for (size, _) in folder.substreams.iter().take(folder.substreams.len() - 1) {
                put_number(out, *size);
            }
        }

        out.push(spec::property::CRC);
        out.push(1);
        for folder in &self.folders {
            for (_, crc) in &folder.substreams {
                out.extend_from_slice(&crc.to_le_bytes());
            }
        }
        out.push(spec::property::END);

        out.push(spec::property::END);
    }

    fn put_files_info(&self, out: &mut Vec<u8>) {
        put_number(out, self.files.len() as u64);

        let streamless: Vec<&FileRecord> = self.files.iter().filter(|f| !f.has_stream).collect();
        if !streamless.is_empty() {
            let bits: Vec<bool> = self.files.iter().map(|f| !f.has_stream).collect();
            let mut body = Vec::new();
            put_bits(&mut body, &bits);
            put_property(out, spec::property::EMPTY_STREAM, &body);

            if streamless.iter().any(|f| f.is_empty_file) {
                let bits: Vec<bool> = streamless.iter().map(|f| f.is_empty_file).collect();
                let mut body = Vec::new();
                put_bits(&mut body, &bits);
                put_property(out, spec::property::EMPTY_FILE, &body);
            }

            if streamless.iter().any(|f| f.is_anti) {
                let bits: Vec<bool> = streamless.iter().map(|f| f.is_anti).collect();
                let mut body = Vec::new();
                put_bits(&mut body, &bits);
                put_property(out, spec::property::ANTI, &body);
            }
        }

        let mut body = vec![0u8];
        for file in &self.files {
            for unit in file.name.encode_utf16() {
                body.extend_from_slice(&unit.to_le_bytes());
            }
            body.extend_from_slice(&[0, 0]);
        }
        put_property(out, spec::property::NAME, &body);

        if self.files.iter().any(|f| f.mtime.is_some()) {
            let defined: Vec<bool> = self.files.iter().map(|f| f.mtime.is_some()).collect();
            let mut body = Vec::new();
            put_defined_bits(&mut body, &defined);
            body.push(0);
            for file in self.files.iter().filter(|f| f.mtime.is_some()) {
                body.extend_from_slice(&filetime_from_unix_nanos(file.mtime.expect("a defined time"), file.mtime_nanos).to_le_bytes());
            }
            put_property(out, spec::property::MTIME, &body);
        }

        if self.files.iter().any(|f| f.attributes.is_some()) {
            let defined: Vec<bool> = self.files.iter().map(|f| f.attributes.is_some()).collect();
            let mut body = Vec::new();
            put_defined_bits(&mut body, &defined);
            body.push(0);
            for file in self.files.iter().filter(|f| f.attributes.is_some()) {
                body.extend_from_slice(&file.attributes.expect("a defined attribute word").to_le_bytes());
            }
            put_property(out, spec::property::WIN_ATTRIBUTES, &body);
        }

        out.push(spec::property::END);
    }
}

fn put_property(out: &mut Vec<u8>, id: u8, body: &[u8]) {
    out.push(id);
    put_number(out, body.len() as u64);
    out.extend_from_slice(body);
}

fn put_folder(out: &mut Vec<u8>, coders: &[CoderSpec]) {
    put_number(out, coders.len() as u64);
    for coder in coders {
        put_coder(out, coder.id, &coder.properties);
    }

    for index in 1..coders.len() as u64 {
        put_number(out, index);
        put_number(out, index - 1);
    }
}

fn put_coder(out: &mut Vec<u8>, id: &[u8], properties: &[u8]) {
    let attributes = if properties.is_empty() { 0 } else { spec::coder_flags::HAS_ATTRIBUTES };
    out.push(id.len() as u8 | attributes);
    out.extend_from_slice(id);

    if !properties.is_empty() {
        put_number(out, properties.len() as u64);
        out.extend_from_slice(properties);
    }
}
