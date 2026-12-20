use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use crate::codecs::{Level, bzip2, compress, gzip, lzip, lzma, xz, zstd};
use crate::pipeline::layout::{self, Claim, Claims, Rejected};
use crate::pipeline::{CreateOptions, CreateSummary, ExtractOptions, ExtractSummary, MEMORY_BUDGET, Restore, Stopper, pool, thread_count};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::platform::accounts::Accounts;
use crate::platform::{EntryKind, EntryMeta, sys};
use crate::tar::header::{Format, Kind};
use crate::tar::{TarReader, TarWriter};
use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::io::COPY_BUF;
use crate::utils::limits::MemoryLimit;
use crate::utils::progress::Reporter;

/// What a tar is compressed with, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrapper {
    /// A plain `.tar`.
    None,
    /// gzip, as in `.tar.gz`.
    Gzip,
    /// bzip2, as in `.tar.bz2`.
    Bzip2,
    /// xz, as in `.tar.xz`.
    Xz,
    /// Zstandard, as in `.tar.zst`.
    Zstd,
    /// Raw LZMA, as in `.tar.lzma`.
    Lzma,
    /// Unix compress, as in `.tar.Z`. Read only.
    Compress,
    /// lzip, as in `.tar.lz`.
    Lzip,
}

impl Wrapper {
    /// Every wrapper.
    pub const ALL: [Wrapper; 8] = [Wrapper::None, Wrapper::Gzip, Wrapper::Bzip2, Wrapper::Xz, Wrapper::Zstd, Wrapper::Lzma, Wrapper::Compress, Wrapper::Lzip];

    /// Whether this build can write this wrapper, not just read it.
    pub fn can_write(self) -> bool {
        match self {
            Wrapper::None | Wrapper::Gzip | Wrapper::Bzip2 | Wrapper::Lzma | Wrapper::Xz | Wrapper::Zstd | Wrapper::Lzip => true,
            Wrapper::Compress => false,
        }
    }

    fn unsupported(self) -> Error {
        Error::Unsupported(Unsupported::Other(match self {
            Wrapper::Compress => "writing .tar.Z (the Unix compress encoder is not implemented yet)",
            _ => "this tarball wrapper",
        }))
    }

    /// A reader of the decompressed tar. A wrapper that lets the stream say
    /// how large a dictionary to keep is held to `limit`.
    fn stream<'a, R: Read + 'a>(self, input: R, limit: MemoryLimit) -> Result<Box<dyn Read + 'a>> {
        match self {
            Wrapper::None => Ok(Box::new(input)),
            Wrapper::Gzip => Ok(Box::new(gzip::GzipReader::new(input))),
            Wrapper::Bzip2 => Ok(Box::new(bzip2::Bzip2Reader::new(input))),
            Wrapper::Lzma => {
                let reader = lzma::alone::reader(input)?;
                limit.allow(reader.dictionary_size() as u64, "the dictionary an LZMA stream declares")?;
                Ok(Box::new(reader))
            }
            Wrapper::Xz => {
                let reader = xz::Reader::new(input, 0);
                Ok(Box::new(match limit.bytes() {
                    Some(bytes) => reader.limit_dictionary(bytes),
                    None => reader,
                }))
            }
            Wrapper::Zstd => {
                let reader = zstd::Reader::new(input, 0);
                Ok(Box::new(match limit.bytes() {
                    Some(bytes) => reader.limit_window(bytes),
                    None => reader,
                }))
            }
            Wrapper::Lzip => {
                let reader = lzip::Reader::new(input);
                Ok(Box::new(match limit.bytes() {
                    Some(bytes) => reader.limit_dictionary(bytes),
                    None => reader,
                }))
            }
            Wrapper::Compress => Ok(Box::new(compress::Reader::new(input))),
        }
    }

    /// Whether a file in this wrapper may be several streams end to end.
    ///
    /// Every one of these formats defines such a file to hold the data of
    /// its streams joined, which is what lets a tarball be compressed in
    /// pieces by several threads. A raw LZMA stream has no such rule; its
    /// writer puts the threads to finding matches instead.
    fn splits(self) -> bool {
        match self {
            Wrapper::Gzip | Wrapper::Bzip2 | Wrapper::Xz | Wrapper::Zstd | Wrapper::Lzip => true,
            Wrapper::None | Wrapper::Lzma | Wrapper::Compress => false,
        }
    }

    /// How much of the tar each piece holds.
    ///
    /// A piece starts with no history, so it has to be long next to the
    /// distance its compressor looks back, or the joins cost ratio: three
    /// dictionaries for LZMA, as xz itself cuts its blocks, and two windows
    /// for zstd. Deflate and bzip2 look back so little that the size hardly
    /// matters.
    fn piece(self, level: Level) -> usize {
        match self {
            Wrapper::Xz | Wrapper::Lzip => 3 * lzma::encode::dictionary_at(usize::MAX, level) as usize,
            Wrapper::Zstd => 2 * zstd::encode::WINDOW_SIZE,
            _ => 2 << 20,
        }
    }

    /// Roughly what one worker holds besides its piece and its output.
    fn worker_memory(self, level: Level) -> usize {
        match self {
            Wrapper::Bzip2 => 24 * 100_000 * level.bzip2_block_size() as usize,
            Wrapper::Xz | Wrapper::Lzip => lzma::encode::encoder_memory(self.piece(level), level),
            Wrapper::Zstd => 64 << 20,
            _ => 3 << 20,
        }
    }

    /// Compress one piece, giving up once `stop` is raised. The pieces of
    /// xz, lzip and zstd are long enough to take seconds, so those look at
    /// the flag as they go; the others are over before it would matter.
    fn compress_piece(self, piece: &[u8], level: Level, stop: &AtomicBool) -> Result<Vec<u8>> {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        match self {
            Wrapper::Gzip => gzip::compress(piece, level, &gzip::Member::default()),
            Wrapper::Bzip2 => bzip2::compress(piece, level.bzip2_block_size()),
            Wrapper::Xz => xz::encode::compress_at_unless(piece, level.search_depth(), level, stop),
            Wrapper::Zstd => zstd::encode::compress_at_unless(piece, true, level.search_depth(), stop),
            Wrapper::Lzip => lzip::compress_at_unless(piece, level.search_depth(), level, stop),
            Wrapper::None | Wrapper::Lzma | Wrapper::Compress => Err(self.unsupported()),
        }
    }
}

const BARE_SUFFIXES: [(&str, &str); 20] = [(".tgz", ".tar"), (".taz", ".tar"), (".tbz2", ".tar"), (".tbz", ".tar"), (".tb2", ".tar"), (".txz", ".tar"), (".tzst", ".tar"), (".tlz", ".tar"), (".tarz", ".tar"), (".tz", ".tar"), (".gzip", ""), (".gz", ""), (".bz2", ""), (".bz", ""), (".xz", ""), (".zstd", ""), (".zst", ""), (".lzma", ""), (".lz", ""), (".z", "")];

const EMPTY_TAR_LIMIT: usize = 1 << 20;

fn bare_name(archive: &Path) -> String {
    let name = archive.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let lower = name.to_ascii_lowercase();

    for (suffix, replacement) in BARE_SUFFIXES {
        if lower.len() > suffix.len() && lower.ends_with(suffix) && name.is_char_boundary(name.len() - suffix.len()) {
            return format!("{}{replacement}", &name[..name.len() - suffix.len()]);
        }
    }
    format!("{name}.out")
}

fn bare_meta(archive: &Path) -> EntryMeta {
    let mtime = fs::metadata(archive).ok().and_then(|md| md.modified().ok()).and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok()).map(|since| since.as_secs() as i64);
    EntryMeta { mtime, ..EntryMeta::file() }
}

fn fill<R: Read>(reader: &mut R, buffer: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::from(e)),
        }
    }
    Ok(filled)
}

fn holds_a_tar(archive: &Path, wrapper: Wrapper, limit: MemoryLimit) -> Result<bool> {
    if wrapper == Wrapper::None {
        return Ok(true);
    }

    let mut reader = wrapper.stream(BufReader::with_capacity(COPY_BUF, crate::utils::io::open(archive)?), limit)?;
    let mut block = [0u8; crate::tar::header::BLOCK];
    if fill(&mut reader, &mut block)? < block.len() {
        return Ok(false);
    }
    if !crate::tar::header::is_zero_block(&block) {
        return Ok(crate::tar::header::parse(&block).is_ok());
    }

    let mut seen = block.len();
    let mut chunk = vec![0u8; COPY_BUF];
    loop {
        let n = fill(&mut reader, &mut chunk)?;
        if n == 0 {
            return Ok(seen.is_multiple_of(block.len()));
        }
        seen += n;
        if seen > EMPTY_TAR_LIMIT || !crate::tar::header::is_zero_block(&chunk[..n]) {
            return Ok(false);
        }
    }
}

pub(crate) fn is_bare(archive: &Path, wrapper: Wrapper, limit: MemoryLimit) -> Result<bool> { Ok(!holds_a_tar(archive, wrapper, limit)?) }

fn bare_entries(archive: &Path, wrapper: Wrapper, limit: MemoryLimit, stopper: &Stopper) -> Result<Vec<crate::pipeline::entry::Entry>> {
    let mut reader = stopper.watch(wrapper.stream(BufReader::with_capacity(COPY_BUF, crate::utils::io::open(archive)?), limit)?);
    let mut chunk = vec![0u8; COPY_BUF];
    let mut size = 0u64;
    loop {
        let n = fill(&mut reader, &mut chunk)?;
        if n == 0 {
            break;
        }
        size += n as u64;
    }

    Ok(vec![crate::pipeline::entry::Entry { name: bare_name(archive), size, meta: bare_meta(archive), detail: crate::pipeline::entry::EntryDetail::Bare }])
}

fn extract_bare(archive: &Path, dest: &Path, wrapper: Wrapper, options: &ExtractOptions, reporter: &Reporter) -> Result<ExtractSummary> {
    let restore = Restore::new(options);
    let stopper = Stopper::new(options);
    let limit = options.memory();
    layout::check_destination(dest)?;
    fs::create_dir_all(dest)?;
    let root = fs::canonicalize(dest)?;

    let name = bare_name(archive);
    let meta = bare_meta(archive);
    let mut summary = ExtractSummary { volumes: vec![archive.to_path_buf()], ..ExtractSummary::default() };

    if !layout::selected(&name, &options.selection) {
        reporter.finish();
        return Ok(summary);
    }

    let mut rejected = Rejected::default();
    let strip = layout::strip_depth(std::iter::once(name.as_str()), options);
    let placed = layout::place(&name, strip, options, &mut rejected)?;
    summary.refused = rejected.refused;
    summary.skipped = rejected.skipped();

    let Some(relative) = placed else {
        reporter.finish();
        return Ok(summary);
    };
    let target = root.join(&relative);
    if !layout::should_write(&target, options.overwrite)? {
        summary.skipped += 1;
        reporter.finish();
        return Ok(summary);
    }

    reporter.set_totals(0, 1);
    reporter.start_entry(&name);

    let mut reader = wrapper.stream(BufReader::with_capacity(COPY_BUF, crate::utils::io::open(archive)?), limit)?;
    let mut out = BufWriter::with_capacity(COPY_BUF, crate::utils::io::create(&target)?);
    let mut chunk = vec![0u8; COPY_BUF];

    let copied = (|| -> Result<u64> {
        let mut written = 0u64;
        loop {
            stopper.check()?;
            let n = fill(&mut reader, &mut chunk)?;
            if n == 0 {
                out.flush()?;
                return Ok(written);
            }
            out.write_all(&chunk[..n])?;
            written += n as u64;
            reporter.add_bytes(n as u64);
        }
    })();

    drop(out);
    let written = match copied {
        Ok(written) => written,
        Err(error) => {
            if error.condemns_output() {
                let _ = fs::remove_file(&target);
            }
            return Err(error);
        }
    };

    restore.apply(&target, &meta)?;
    reporter.finish_entry();

    summary.files = 1;
    summary.bytes = written;
    summary.owners_not_restored = restore.refused();
    reporter.finish();
    Ok(summary)
}

const SPARSE_MINIMUM: u64 = 1 << 20;

/// A tar whose entries can be reached in any order.
enum Source {
    Plain(std::path::PathBuf),
    Buffered(Vec<u8>),
}

/// How a tarball's bytes are to be had.
enum Opened<'a> {
    /// Entries can be reached in any order, so they are planned first and
    /// then written by several threads.
    Random(Source),

    /// The decompressed tar is too large to hold, so it can only be read
    /// once, from front to back. What was read while finding that out comes
    /// first.
    Stream(Box<dyn Read + 'a>),
}

impl Source {
    /// Open `path`, decompressing into memory while that stays under `hold`.
    fn open<'a>(path: &Path, wrapper: Wrapper, hold: u64, limit: MemoryLimit, stopper: &'a Stopper) -> Result<Opened<'a>> {
        if wrapper == Wrapper::None {
            return Ok(Opened::Random(Source::Plain(path.to_path_buf())));
        }

        let mut reader = stopper.watch(wrapper.stream(BufReader::with_capacity(COPY_BUF, crate::utils::io::open(path)?), limit)?);
        let mut held = Vec::new();
        let mut chunk = vec![0u8; COPY_BUF];

        loop {
            let n = fill(&mut reader, &mut chunk)?;
            if n == 0 {
                return Ok(Opened::Random(Source::Buffered(held)));
            }
            held.extend_from_slice(&chunk[..n]);
            if held.len() as u64 > hold {
                return Ok(Opened::Stream(Box::new(std::io::Cursor::new(held).chain(reader))));
            }
        }
    }

    fn access(&self) -> Access<'_> {
        match self {
            Source::Plain(path) => Access::File(path),
            Source::Buffered(plain) => Access::Memory(plain),
        }
    }
}

#[derive(Clone, Copy)]
enum Access<'a> {
    File(&'a Path),
    Memory(&'a [u8]),
}

impl Access<'_> {
    fn open(&self) -> Result<Box<dyn ReadSeek + Send + '_>> {
        Ok(match self {
            Access::File(path) => Box::new(BufReader::with_capacity(COPY_BUF, crate::utils::io::open(path)?)),
            Access::Memory(plain) => Box::new(std::io::Cursor::new(*plain)),
        })
    }

    fn len(&self) -> Result<u64> {
        Ok(match self {
            Access::File(path) => crate::utils::io::named(fs::metadata(path), path)?.len(),
            Access::Memory(plain) => plain.len() as u64,
        })
    }
}

trait ReadSeek: Read + std::io::Seek {}
impl<T: Read + std::io::Seek> ReadSeek for T {}

trait Encoding: Sized {
    fn start(out: BufWriter<File>, depth: usize, level: Level, threads: usize, stop: Option<Arc<AtomicBool>>) -> Result<Self>;
    fn push(&mut self, bytes: &[u8]) -> Result<()>;
    fn finish(self) -> Result<BufWriter<File>>;

    fn once(plain: &[u8], depth: usize, level: Level, threads: usize, stop: Option<Arc<AtomicBool>>) -> Result<Vec<u8>>;
    fn threshold(level: Level) -> usize;
}

impl Encoding for lzma::alone::Writer<BufWriter<File>> {
    fn start(out: BufWriter<File>, depth: usize, level: Level, threads: usize, stop: Option<Arc<AtomicBool>>) -> Result<Self> {
        let writer = lzma::alone::Writer::new(out, depth, level)?.on_threads(threads);
        Ok(match stop {
            Some(flag) => writer.stopping_on(flag),
            None => writer,
        })
    }

    fn push(&mut self, bytes: &[u8]) -> Result<()> { lzma::alone::Writer::push(self, bytes) }
    fn finish(self) -> Result<BufWriter<File>> { lzma::alone::Writer::finish(self) }

    fn once(plain: &[u8], depth: usize, level: Level, threads: usize, stop: Option<Arc<AtomicBool>>) -> Result<Vec<u8>> { lzma::alone::compress_unless(plain, depth, level, threads, stop) }
    fn threshold(level: Level) -> usize { lzma::encode::dictionary_at(usize::MAX, level) as usize }
}

struct Staged<E: Encoding> {
    held: Vec<u8>,
    stream: Option<E>,
    file: Option<BufWriter<File>>,
    depth: usize,
    level: Level,
    threads: usize,
    stop: Option<Arc<AtomicBool>>,
}

impl<E: Encoding> Staged<E> {
    fn new(file: BufWriter<File>, depth: usize, level: Level, threads: usize, stop: Option<Arc<AtomicBool>>) -> Self { Staged { held: Vec::new(), stream: None, file: Some(file), depth, level, threads, stop } }

    fn push(&mut self, bytes: &[u8]) -> Result<()> {
        if let Some(stream) = &mut self.stream {
            return stream.push(bytes);
        }

        self.held.extend_from_slice(bytes);
        if self.held.len() <= E::threshold(self.level) {
            return Ok(());
        }

        let file = self.file.take().ok_or_else(|| Error::malformed("internal: the tarball sink was already finished"))?;
        let mut stream = E::start(file, self.depth, self.level, self.threads, self.stop.clone())?;
        stream.push(&std::mem::take(&mut self.held))?;
        self.stream = Some(stream);
        Ok(())
    }

    fn finish(self) -> Result<()> {
        let mut file = match self.stream {
            Some(stream) => stream.finish()?,
            None => {
                let mut file = self.file.ok_or_else(|| Error::malformed("internal: the tarball sink was already finished"))?;
                file.write_all(&E::once(&self.held, self.depth, self.level, self.threads, self.stop)?)?;
                file
            }
        };
        file.flush()?;
        Ok(())
    }
}

struct Parallel {
    out: BufWriter<File>,
    wrapper: Wrapper,
    level: Level,
    filling: Vec<u8>,
    queued: Vec<Vec<u8>>,
    chunk: usize,
    threads: usize,
    stop: Option<Arc<AtomicBool>>,
}

impl Parallel {
    /// What each thread asked for adds to what the workers together may
    /// hold, and the most that may come to.
    ///
    /// A worker holds its piece, its output and its compressor's tables:
    /// about 26 MiB for bzip2, 130 MiB for xz at the default level, which
    /// is what xz itself gives each of its threads, and close to a gigabyte
    /// for xz at its best. The budget the rest of the pipeline works to,
    /// 64 MiB, would leave bzip2 two workers and xz less than one. This one
    /// gives every compressor but xz at its best a worker per thread, up to
    /// sixteen, and that one two.
    const PER_THREAD: usize = 128 << 20;
    const BUDGET_MAX: usize = 2 << 30;

    fn new(out: BufWriter<File>, wrapper: Wrapper, level: Level, threads: Option<usize>, stop: Option<Arc<AtomicBool>>) -> Self {
        let wanted = thread_count(threads, usize::MAX);
        let chunk = wrapper.piece(level);

        let budget = (wanted * Self::PER_THREAD).clamp(512 << 20, Self::BUDGET_MAX);
        let each = chunk + chunk / 2 + wrapper.worker_memory(level);
        let threads = ((budget / each).max(1)).min(wanted);

        Parallel { out, wrapper, level, filling: Vec::new(), queued: Vec::new(), chunk, threads, stop }
    }

    fn wave(&mut self) -> Result<()> {
        if self.queued.is_empty() {
            return Ok(());
        }

        static NEVER: AtomicBool = AtomicBool::new(false);
        let (wrapper, level, stop) = (self.wrapper, self.level, self.stop.as_deref().unwrap_or(&NEVER));
        let pieces = std::mem::take(&mut self.queued);
        let packed: Vec<std::sync::Mutex<Option<Vec<u8>>>> = (0..pieces.len()).map(|_| std::sync::Mutex::new(None)).collect();

        pool::for_each(
            pieces.len(),
            self.threads.min(pieces.len()),
            || Ok(()),
            |(), slot| {
                let done = wrapper.compress_piece(&pieces[slot], level, stop)?;
                *packed[slot].lock().unwrap_or_else(|p| p.into_inner()) = Some(done);
                Ok(())
            },
        )?;

        for slot in packed {
            let done = slot.into_inner().unwrap_or_else(|p| p.into_inner()).ok_or_else(|| Error::malformed("internal: a piece was not compressed"))?;
            self.out.write_all(&done)?;
        }

        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        if !self.filling.is_empty() {
            let piece = std::mem::take(&mut self.filling);
            self.queued.push(piece);
        }
        self.wave()?;
        self.out.flush()?;
        Ok(())
    }
}

impl Write for Parallel {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut rest = buf;

        while !rest.is_empty() {
            let room = self.chunk - self.filling.len();
            let take = room.min(rest.len());
            self.filling.extend_from_slice(&rest[..take]);
            rest = &rest[take..];

            if self.filling.len() == self.chunk {
                let piece = std::mem::take(&mut self.filling);
                self.queued.push(piece);

                if self.queued.len() >= self.threads {
                    self.wave()?;
                }
            }
        }

        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

enum Sink {
    Plain(BufWriter<File>),
    Split(Box<Parallel>),
    Lzma(Box<Staged<lzma::alone::Writer<BufWriter<File>>>>),
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Sink::Plain(inner) => inner.write(buf),
            Sink::Split(inner) => inner.write(buf),
            Sink::Lzma(inner) => {
                inner.push(buf).map_err(std::io::Error::other)?;
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Sink::Plain(inner) => inner.flush(),
            Sink::Split(inner) => inner.flush(),
            Sink::Lzma(..) => Ok(()),
        }
    }
}

impl Sink {
    fn over(file: File, wrapper: Wrapper, level: Level, threads: Option<usize>, stop: Option<Arc<AtomicBool>>) -> Result<Self> {
        let file = BufWriter::with_capacity(COPY_BUF, file);

        Ok(match wrapper {
            Wrapper::None => Sink::Plain(file),
            w if w.splits() => Sink::Split(Box::new(Parallel::new(file, wrapper, level, threads, stop))),
            Wrapper::Lzma => Sink::Lzma(Box::new(Staged::new(file, level.search_depth(), level, thread_count(threads, usize::MAX), stop))),
            other => return Err(other.unsupported()),
        })
    }

    fn finish(self) -> Result<()> {
        match self {
            Sink::Plain(mut file) => {
                file.flush()?;
                Ok(())
            }
            Sink::Split(inner) => inner.finish(),
            Sink::Lzma(inner) => inner.finish(),
        }
    }
}

pub fn create<I, P>(archive: &Path, inputs: I, wrapper: Wrapper, options: &CreateOptions, reporter: &Reporter) -> Result<CreateSummary>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    if !wrapper.can_write() {
        return Err(wrapper.unsupported());
    }
    refuse_options_a_tarball_cannot_keep(options)?;

    let mut sources = Vec::new();
    let mut specials = 0u64;
    let own = crate::pipeline::output::Own::of(archive);
    for input in inputs {
        crate::pipeline::create::collect(input.as_ref(), input.as_ref(), &mut sources, options, &mut specials, &own)?;
    }
    sources.sort_by(|a, b| a.name.cmp(&b.name));

    let links = find_hard_links(&sources);

    let total: u64 = sources.iter().enumerate().filter(|(i, s)| s.meta.kind == EntryKind::File && !links.contains_key(i)).map(|(_, s)| s.size).sum();
    reporter.set_totals(total, sources.len() as u64);

    let mut summary = CreateSummary { volumes: 1, specials, ..CreateSummary::default() };
    let stopper = Stopper::of(options);
    let (file, landing) = crate::pipeline::output::Landing::open(archive)?;

    {
        let sink = Sink::over(file, wrapper, options.level, options.threads, stopper.flag())?;
        let mut tar = TarWriter::with_format(sink, Format::Pax);
        let mut owners = Owners::new();

        let mut buffer = vec![0u8; COPY_BUF];

        for (index, source) in sources.iter().enumerate() {
            let named = owners.named(&source.meta);
            let (name, path, meta, size) = (&source.name, &source.path, &named, &source.size);
            stopper.check()?;
            reporter.start_entry(name);

            if let Some(target) = links.get(&index) {
                tar.add_hard_link(name, meta, target)?;
                summary.hardlinks += 1;
                reporter.finish_entry();
                continue;
            }

            match meta.kind {
                EntryKind::Directory => {
                    tar.start_entry(name, meta, 0, "")?;
                    summary.directories += 1;
                }
                EntryKind::Symlink => {
                    let target = sys::read_symlink_target(path)?;
                    tar.start_entry(name, meta, 0, &String::from_utf8_lossy(&target))?;
                    summary.symlinks += 1;
                }
                EntryKind::File => {
                    let mut file = stopper.watch(crate::utils::io::open(path)?);

                    if options.sparse && *size >= SPARSE_MINIMUM {
                        if tar.add_sparse_from(name, meta, &mut file, *size)? {
                            reporter.add_bytes(*size);
                            summary.files += 1;
                            summary.bytes += *size;
                            reporter.finish_entry();
                            continue;
                        }
                        std::io::Seek::rewind(&mut file)?;
                    }

                    tar.start_entry(name, meta, *size, "")?;
                    let mut written = 0u64;

                    while written < *size {
                        let want = crate::utils::io::at_most(buffer.len(), *size - written);
                        let n = file.read(&mut buffer[..want])?;
                        if n == 0 {
                            break;
                        }
                        tar.write_data(&buffer[..n])?;
                        written += n as u64;
                        reporter.add_bytes(n as u64);
                    }

                    // A file that shrank while it was read. Its header has
                    // already promised the size it had, so the rest is made
                    // up in zeros, as GNU tar does, a buffer at a time: what
                    // is missing can be the whole of a very large file.
                    if written < *size {
                        buffer.fill(0);
                        while written < *size {
                            let want = crate::utils::io::at_most(buffer.len(), *size - written);
                            tar.write_data(&buffer[..want])?;
                            written += want as u64;
                        }
                    }

                    tar.finish_entry(*size)?;
                    summary.files += 1;
                    summary.bytes += *size;
                }
            }

            reporter.finish_entry();
        }

        tar.finish()?.finish()?;
    }

    landing.settle()?;
    summary.archive_size = fs::metadata(archive)?.len();
    reporter.finish();
    Ok(summary)
}

fn refuse_options_a_tarball_cannot_keep(options: &CreateOptions) -> Result<()> {
    if options.password.is_some() {
        return Err(Error::Unsupported(Unsupported::Other("encrypting a tarball; tar has no entry encryption, and writing it unencrypted would not be what was asked for")));
    }
    if options.volume_size.is_some() {
        return Err(Error::Unsupported(Unsupported::Other("splitting a tarball across volumes")));
    }
    if options.method.is_some() {
        return Err(Error::Unsupported(Unsupported::Other("choosing a per-entry compression method for a tarball; the wrapper compresses the whole stream")));
    }
    if !options.comment.is_empty() {
        return Err(Error::Unsupported(Unsupported::Other("an archive comment on a tarball; tar has nowhere to store one")));
    }

    Ok(())
}

fn find_hard_links(sources: &[crate::pipeline::create::Source]) -> HashMap<usize, String> {
    let mut first: HashMap<(u64, u64), &str> = HashMap::new();
    let mut links = HashMap::new();

    for (index, source) in sources.iter().enumerate() {
        if source.meta.kind != EntryKind::File {
            continue;
        }
        let Some(identity) = source.identity else { continue };

        match first.get(&identity) {
            Some(target) => {
                links.insert(index, (*target).to_owned());
            }
            None => {
                first.insert(identity, &source.name);
            }
        }
    }

    links
}

struct Body {
    index: usize,
    target: std::path::PathBuf,
}

fn write_bodies(source: &Source, found: &[Scanned], bodies: &[Body], options: &ExtractOptions, restore: &Restore, stopper: &Stopper, reporter: &Reporter) -> Result<u64> {
    if bodies.is_empty() {
        return Ok(0);
    }

    let access = source.access();
    let written = std::sync::atomic::AtomicU64::new(0);
    let threads = thread_count(options.threads, bodies.len());
    let open = || Ok((access.open()?, vec![0u8; COPY_BUF]));

    pool::for_each(bodies.len(), threads, open, |(input, buffer), slot| {
        let body = &bodies[slot];
        stopper.check()?;
        let entry = &found[body.index];

        reporter.start_entry(&entry.name);
        input.seek(std::io::SeekFrom::Start(entry.offset))?;
        let mut stored = stopper.watch((&mut *input).take(entry.stored));

        let produced = discard_if_condemned(&body.target, || {
            if let Some(recorded) = &entry.sparse {
                let mut file = crate::utils::io::create(&body.target)?;

                let parsed;
                let map = if recorded.in_data {
                    parsed = crate::tar::sparse::read_map(&mut stored, recorded.real_size, entry.stored, options.memory())?.0;
                    &parsed
                } else {
                    recorded
                };

                let data = map.stored_size();
                crate::tar::sparse::restore(map, &mut stored, &mut file, buffer, |n| reporter.add_bytes(n))?;
                file.set_len(map.real_size)?;
                reporter.add_bytes(map.real_size - data);
                return Ok(map.real_size);
            }

            let mut out = BufWriter::with_capacity(COPY_BUF, crate::utils::io::create(&body.target)?);
            let mut left = entry.stored;
            while left > 0 {
                let want = left.min(buffer.len() as u64) as usize;
                stored.read_exact(&mut buffer[..want]).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed(format!("tar entry {:?} ends early", entry.name)) } else { Error::from(e) })?;
                out.write_all(&buffer[..want])?;
                left -= want as u64;
                reporter.add_bytes(want as u64);
            }
            out.flush()?;
            Ok(entry.stored)
        })?;

        restore.apply(&body.target, &entry.meta)?;

        written.fetch_add(produced, std::sync::atomic::Ordering::Relaxed);
        reporter.finish_entry();
        Ok(())
    })?;

    Ok(written.load(std::sync::atomic::Ordering::Relaxed))
}

/// Run `write`, and if it fails in a way that says the bytes are wrong,
/// remove the file it was writing rather than leave it half made.
fn discard_if_condemned<T>(target: &Path, write: impl FnOnce() -> Result<T>) -> Result<T> {
    write().inspect_err(|error| {
        if error.condemns_output() {
            let _ = fs::remove_file(target);
        }
    })
}

pub fn extract(archive: &Path, dest: &Path, wrapper: Wrapper, options: &ExtractOptions, reporter: &Reporter) -> Result<ExtractSummary> {
    if !holds_a_tar(archive, wrapper, options.memory())? {
        return extract_bare(archive, dest, wrapper, options, reporter);
    }

    let restore = Restore::new(options);
    let stopper = Stopper::new(options);
    layout::check_destination(dest)?;
    fs::create_dir_all(dest)?;
    let root = fs::canonicalize(dest)?;

    let limit = options.memory();
    let hold = MEMORY_BUDGET.min(options.memory_limit.unwrap_or(u64::MAX));

    let source = match Source::open(archive, wrapper, hold, limit, &stopper)? {
        Opened::Random(source) => source,
        Opened::Stream(stream) => {
            let mut summary = ExtractSummary::default();
            let reopen = || -> Result<Box<dyn Read + '_>> { Ok(Box::new(stopper.watch(wrapper.stream(BufReader::with_capacity(COPY_BUF, crate::utils::io::open(archive)?), limit)?))) };

            // Stripping a shared root needs every name before the first
            // file can be placed, and the stream can be read only once. So
            // it is decoded a first time just for its names.
            let (stream, strip) = if options.strip_root {
                drop(stream);
                let found = scan(reopen()?)?;
                let chosen: Vec<&Scanned> = found.iter().filter(|e| layout::selected(&e.name, &options.selection)).collect();
                reporter.set_totals(chosen.iter().map(|e| e.size).sum(), chosen.len() as u64);
                (reopen()?, layout::strip_depth(chosen.iter().map(|e| e.name.as_str()), options))
            } else {
                (stream, options.strip_components)
            };

            extract_in_passing(TarReader::new(stream).within(limit), &root, strip, options, &restore, &stopper, reporter, &mut summary)?;

            summary.owners_not_restored = restore.refused();
            summary.volumes = vec![archive.to_path_buf()];
            reporter.finish();
            return Ok(summary);
        }
    };

    let found = scan_at(source.access(), &stopper)?;
    let chosen: Vec<&Scanned> = found.iter().filter(|e| layout::selected(&e.name, &options.selection)).collect();
    let strip = layout::strip_depth(chosen.iter().map(|e| e.name.as_str()), options);

    let mut rejected = Rejected::default();
    let mut claims = Claims::for_destination(&root);
    let mut planned: Vec<(std::path::PathBuf, usize)> = Vec::new();

    for (index, entry) in found.iter().enumerate() {
        if matches!(entry.name.trim_end_matches('/'), "" | ".") || !layout::selected(&entry.name, &options.selection) {
            continue;
        }
        let Some(relative) = layout::place(&entry.name, strip, options, &mut rejected)? else { continue };
        let kind = if entry.name.ends_with('/') { EntryKind::Directory } else { EntryKind::File };

        match claims.claim(&relative, planned.len(), kind, options.overwrite, &mut rejected)? {
            Claim::Fresh => planned.push((relative, index)),
            Claim::Replaces(slot) => planned[slot] = (relative, index),
            Claim::Drop => {}
        }
    }

    let planned_bytes: u64 = planned.iter().map(|(_, index)| found[*index].size).sum();
    reporter.set_totals(planned_bytes, planned.len() as u64);

    let mut summary = ExtractSummary { refused: rejected.refused, ..ExtractSummary::default() };
    let mut bodies: Vec<Body> = Vec::new();
    let mut pending_links: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    let mut directories: Vec<(std::path::PathBuf, usize)> = Vec::new();

    let planned_links: crate::platform::policy::PlannedLinks = planned.iter().filter(|(_, index)| found[*index].meta.kind == EntryKind::Symlink).map(|(relative, _)| root.join(relative)).collect();

    // What the archive holds where each link points, for a system that
    // makes a link to a directory differently. A link is made in its turn
    // here, often before the directory it points at.
    let mut shapes = crate::platform::policy::Shapes::where_links_have_kinds();
    for (relative, index) in &planned {
        let entry = &found[*index];
        match entry.meta.kind {
            _ if entry.kind == Kind::HardLink => shapes.file(relative),
            EntryKind::Directory => shapes.directory(relative),
            EntryKind::File => shapes.file(relative),
            EntryKind::Symlink => shapes.link(relative, &entry.linkname),
        }
    }

    for (relative, index) in &planned {
        stopper.check()?;
        let entry = &found[*index];
        let target = root.join(relative);

        if entry.kind == Kind::HardLink {
            reporter.finish_entry();
            let mut ignored = Rejected::default();
            match layout::place(&entry.linkname, strip, options, &mut ignored)? {
                Some(link_target) => pending_links.push((relative.clone(), link_target)),
                None => summary.refused += 1,
            }
            continue;
        }

        if matches!(entry.kind, Kind::CharDevice | Kind::BlockDevice | Kind::Fifo) {
            reporter.finish_entry();
            summary.specials += 1;
            continue;
        }

        match entry.meta.kind {
            EntryKind::Directory => {
                reporter.finish_entry();
                if !layout::make_room(&root, relative, options)? {
                    summary.refused += 1;
                    continue;
                }
                directories.push((relative.clone(), *index));
                summary.directories += 1;
            }

            EntryKind::Symlink => {
                reporter.finish_entry();
                if !options.restore_symlinks {
                    summary.skipped += 1;
                    continue;
                }
                if !layout::make_room_for(&root, relative, options)? {
                    summary.refused += 1;
                    continue;
                }
                if crate::platform::policy::symlink_target_escapes(&root, &target, &entry.linkname, &planned_links) {
                    if options.unsafe_entries == crate::pipeline::UnsafeEntries::Skip {
                        summary.refused += 1;
                        continue;
                    }
                    return Err(Error::UnsafeEntryPath { name: entry.name.clone(), reason: crate::utils::error::PathRejection::SymlinkEscape });
                }
                if !layout::should_write(&target, options.overwrite)? {
                    summary.skipped += 1;
                    continue;
                }
                sys::create_symlink_to(&entry.linkname, &target, shapes.knows(relative, &entry.linkname, &entry.meta))?;
                restore.apply(&target, &entry.meta)?;
                summary.symlinks += 1;
            }

            EntryKind::File => {
                if !layout::make_room_for(&root, relative, options)? {
                    summary.refused += 1;
                    reporter.finish_entry();
                    continue;
                }
                if !layout::should_write(&target, options.overwrite)? {
                    summary.skipped += 1;
                    reporter.finish_entry();
                    continue;
                }
                bodies.push(Body { index: *index, target });
            }
        }
    }

    summary.files += bodies.len() as u64;
    summary.bytes += write_bodies(&source, &found, &bodies, options, &restore, &stopper, reporter)?;

    make_hard_links(&root, pending_links, options, &mut summary)?;
    date_directories(&root, directories.iter().map(|(relative, index)| (relative.as_path(), &found[*index].meta)), &restore)?;

    summary.skipped += rejected.skipped();
    summary.owners_not_restored = restore.refused();
    summary.volumes = vec![archive.to_path_buf()];
    reporter.finish();
    Ok(summary)
}

fn make_hard_links(root: &Path, links: impl IntoIterator<Item = (std::path::PathBuf, std::path::PathBuf)>, options: &ExtractOptions, summary: &mut ExtractSummary) -> Result<()> {
    for (relative, link_target) in links {
        let path = root.join(&relative);
        let source = root.join(&link_target);

        if !layout::make_room_for(root, &relative, options)? {
            summary.refused += 1;
            continue;
        }
        if !layout::should_write(&path, options.overwrite)? {
            summary.skipped += 1;
            continue;
        }

        // The file a link names may lie behind a symbolic link, one from
        // this archive or one that stood in the destination already, and
        // linking to it would bring a file from outside in. That is an
        // unsafe entry like any other: it stops the extraction unless the
        // caller asked for such entries to be passed over.
        if crate::platform::policy::crosses_link(root, &link_target) {
            if options.unsafe_entries == crate::pipeline::UnsafeEntries::Skip {
                summary.refused += 1;
                continue;
            }
            return Err(Error::UnsafeEntryPath { name: relative.to_string_lossy().into_owned(), reason: crate::utils::error::PathRejection::SymlinkEscape });
        }
        if !source.exists() {
            summary.skipped += 1;
            continue;
        }

        sys::create_hard_link(&source, &path)?;
        summary.hardlinks += 1;
    }
    Ok(())
}

/// Give directories their recorded times and permissions, deepest first, now
/// that nothing more will be written into them.
fn date_directories<'a>(root: &Path, directories: impl Iterator<Item = (&'a Path, &'a EntryMeta)>, restore: &Restore) -> Result<()> {
    if !restore.anything() {
        return Ok(());
    }

    let mut directories: Vec<(&Path, &EntryMeta)> = directories.collect();
    directories.sort_by_key(|(relative, _)| std::cmp::Reverse(relative.components().count()));

    for (relative, meta) in directories {
        let target = root.join(relative);
        if target.exists() {
            restore.apply(&target, meta)?;
        }
    }
    Ok(())
}

/// What one claimed path has added to the summary so far, so that a later
/// entry of the same name can take it back.
#[derive(Default)]
struct Taken {
    files: u64,
    bytes: u64,
    skipped: u64,
    refused: u64,
    specials: u64,
    written: Option<std::path::PathBuf>,
    turn: u32,
}

struct LaterLink {
    slot: usize,
    turn: u32,
    relative: std::path::PathBuf,
    name: String,
    target: String,
    meta: EntryMeta,
}

/// Extract a tar that can be read only once, writing each file as its bytes
/// go by.
///
/// The planned extraction reads every header first, settles which entry
/// wins each path, and only then writes. Here an entry is written before the
/// ones after it are known, so when a later entry claims the same path, what
/// the earlier one did is undone: its file is removed and its counts taken
/// back. (A directory made only to hold that file stays, empty.) Links wait
/// until every file is written, as they must be made last to be judged
/// against everything else the archive holds.
///
/// A fault is met when the pass reaches it, so an extraction that fails
/// leaves the entries before the fault on disk, where the planned one would
/// often have written nothing yet.
#[allow(clippy::too_many_arguments)]
fn extract_in_passing<R: Read>(mut reader: TarReader<R>, root: &Path, strip: usize, options: &ExtractOptions, restore: &Restore, stopper: &Stopper, reporter: &Reporter, summary: &mut ExtractSummary) -> Result<()> {
    let mut rejected = Rejected::default();
    let mut claims = Claims::for_destination(root);
    let mut slots: Vec<Taken> = Vec::new();

    // What the archive holds where each link points, for a system that
    // makes a link to a directory differently.
    let mut shapes = crate::platform::policy::Shapes::where_links_have_kinds();

    let mut symlinks: Vec<LaterLink> = Vec::new();
    let mut hardlinks: Vec<(usize, u32, std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    let mut directories: Vec<(std::path::PathBuf, EntryMeta)> = Vec::new();
    let mut buffer = vec![0u8; COPY_BUF];

    while let Some(entry) = reader.next_entry()? {
        stopper.check()?;

        let mut name = entry.name.clone();
        if entry.entry_kind() == EntryKind::Directory && !name.ends_with('/') {
            name.push('/');
        }

        let wanted = !matches!(name.trim_end_matches('/'), "" | ".") && layout::selected(&name, &options.selection);
        let placed = if wanted { layout::place(&name, strip, options, &mut rejected)? } else { None };
        let Some(relative) = placed else {
            reader.skip_data(&entry)?;
            continue;
        };

        let kind = if name.ends_with('/') { EntryKind::Directory } else { EntryKind::File };
        let slot = match claims.claim(&relative, slots.len(), kind, options.overwrite, &mut rejected)? {
            Claim::Fresh => {
                slots.push(Taken::default());
                slots.len() - 1
            }
            Claim::Replaces(slot) => {
                let earlier = std::mem::take(&mut slots[slot]);
                summary.files -= earlier.files;
                summary.bytes -= earlier.bytes;
                summary.skipped -= earlier.skipped;
                summary.refused -= earlier.refused;
                summary.specials -= earlier.specials;
                if let Some(written) = earlier.written {
                    let _ = fs::remove_file(written);
                }
                slots[slot].turn = earlier.turn + 1;
                slot
            }
            Claim::Drop => {
                reader.skip_data(&entry)?;
                continue;
            }
        };
        let turn = slots[slot].turn;
        let target = root.join(&relative);

        match entry.meta.kind {
            EntryKind::Directory if entry.kind != Kind::HardLink => shapes.directory(&relative),
            EntryKind::Symlink if entry.kind != Kind::HardLink => shapes.link(&relative, &entry.linkname),
            _ => shapes.file(&relative),
        }

        if entry.kind == Kind::HardLink {
            reporter.finish_entry();
            let mut ignored = Rejected::default();
            match layout::place(&entry.linkname, strip, options, &mut ignored)? {
                Some(link_target) => hardlinks.push((slot, turn, relative, link_target)),
                None => {
                    summary.refused += 1;
                    slots[slot].refused = 1;
                }
            }
            reader.skip_data(&entry)?;
            continue;
        }

        if matches!(entry.kind, Kind::CharDevice | Kind::BlockDevice | Kind::Fifo) {
            reporter.finish_entry();
            summary.specials += 1;
            slots[slot].specials = 1;
            reader.skip_data(&entry)?;
            continue;
        }

        match entry.meta.kind {
            EntryKind::Directory => {
                reporter.finish_entry();
                reader.skip_data(&entry)?;
                if !layout::make_room(root, &relative, options)? {
                    summary.refused += 1;
                    continue;
                }
                directories.push((relative, entry.meta.clone()));
                summary.directories += 1;
            }

            EntryKind::Symlink => {
                reporter.finish_entry();
                if options.restore_symlinks {
                    symlinks.push(LaterLink { slot, turn, relative, name: entry.name.clone(), target: entry.linkname.clone(), meta: entry.meta.clone() });
                } else {
                    summary.skipped += 1;
                    slots[slot].skipped = 1;
                }
                reader.skip_data(&entry)?;
            }

            EntryKind::File => {
                if !layout::make_room_for(root, &relative, options)? {
                    summary.refused += 1;
                    slots[slot].refused = 1;
                    reporter.finish_entry();
                    reader.skip_data(&entry)?;
                    continue;
                }
                if !layout::should_write(&target, options.overwrite)? {
                    summary.skipped += 1;
                    slots[slot].skipped = 1;
                    reporter.finish_entry();
                    reader.skip_data(&entry)?;
                    continue;
                }

                reporter.start_entry(&entry.name);
                let bytes = discard_if_condemned(&target, || {
                    if entry.is_sparse() {
                        let mut file = crate::utils::io::create(&target)?;
                        return reader.restore_sparse(&entry, &mut file, &mut buffer, |n| reporter.add_bytes(n));
                    }
                    let mut out = BufWriter::with_capacity(COPY_BUF, crate::utils::io::create(&target)?);
                    let copied = reader.copy_data(&entry, &mut out, &mut buffer, |n| reporter.add_bytes(n))?;
                    out.flush()?;
                    Ok(copied)
                })?;
                restore.apply(&target, &entry.meta)?;

                summary.files += 1;
                summary.bytes += bytes;
                slots[slot] = Taken { files: 1, bytes, written: Some(target), turn, ..Taken::default() };
                reporter.finish_entry();
            }
        }
    }

    read_out(reader.into_inner())?;

    symlinks.retain(|link| slots[link.slot].turn == link.turn);
    let planned_links: crate::platform::policy::PlannedLinks = symlinks.iter().map(|link| root.join(&link.relative)).collect();

    for link in &symlinks {
        stopper.check()?;
        let target = root.join(&link.relative);
        if !layout::make_room_for(root, &link.relative, options)? {
            summary.refused += 1;
            continue;
        }

        // Had the link been known before the files, an entry stored beneath
        // it would have been refused for passing through a link. It was
        // written into a real directory of the link's name instead, which is
        // the same archive playing the same trick, so the link is refused.
        let beneath = fs::symlink_metadata(&target).is_ok_and(|found| found.is_dir());
        if beneath || crate::platform::policy::symlink_target_escapes(root, &target, &link.target, &planned_links) {
            if options.unsafe_entries == crate::pipeline::UnsafeEntries::Skip {
                summary.refused += 1;
                continue;
            }
            return Err(Error::UnsafeEntryPath { name: link.name.clone(), reason: crate::utils::error::PathRejection::SymlinkEscape });
        }
        if !layout::should_write(&target, options.overwrite)? {
            summary.skipped += 1;
            continue;
        }
        sys::create_symlink_to(&link.target, &target, shapes.knows(&link.relative, &link.target, &link.meta))?;
        restore.apply(&target, &link.meta)?;
        summary.symlinks += 1;
    }

    make_hard_links(root, hardlinks.into_iter().filter(|(slot, turn, ..)| slots[*slot].turn == *turn).map(|(_, _, relative, link_target)| (relative, link_target)), options, summary)?;
    date_directories(root, directories.iter().map(|(relative, meta)| (relative.as_path(), meta)), restore)?;

    summary.refused += rejected.refused;
    summary.skipped += rejected.skipped();
    Ok(())
}

struct Owners {
    accounts: Accounts,
    user: Option<(u32, Option<Arc<str>>)>,
    group: Option<(u32, Option<Arc<str>>)>,
}

impl Owners {
    fn new() -> Self { Owners { accounts: Accounts::load(), user: None, group: None } }

    fn named(&mut self, meta: &EntryMeta) -> EntryMeta {
        let user = match meta.user.clone() {
            Some(name) => Some(name),
            None => match meta.uid {
                Some(id) => {
                    if !matches!(&self.user, Some((seen, _)) if *seen == id) {
                        self.user = Some((id, self.accounts.user_name(id).map(Arc::from)));
                    }
                    self.user.as_ref().and_then(|(_, name)| name.clone())
                }
                None => None,
            },
        };

        let group = match meta.group.clone() {
            Some(name) => Some(name),
            None => match meta.gid {
                Some(id) => {
                    if !matches!(&self.group, Some((seen, _)) if *seen == id) {
                        self.group = Some((id, self.accounts.group_name(id).map(Arc::from)));
                    }
                    self.group.as_ref().and_then(|(_, name)| name.clone())
                }
                None => None,
            },
        };

        EntryMeta { user, group, ..meta.clone() }
    }
}

pub fn entries(archive: &Path, wrapper: Wrapper) -> Result<Vec<crate::pipeline::entry::Entry>> { entries_within(archive, wrapper, MemoryLimit::default()) }

pub fn entries_within(archive: &Path, wrapper: Wrapper, limit: MemoryLimit) -> Result<Vec<crate::pipeline::entry::Entry>> { entries_watched(archive, wrapper, limit, &Stopper::never()) }

/// List a tarball, giving up with [`Error::Cancelled`] once `stopper` is
/// tripped.
///
/// Listing a compressed tarball decodes all of it, which for a large one
/// takes as long as extracting it does, so it has to be as easy to stop.
pub(crate) fn entries_watched(archive: &Path, wrapper: Wrapper, limit: MemoryLimit, stopper: &Stopper) -> Result<Vec<crate::pipeline::entry::Entry>> {
    stopper.check()?;
    if !holds_a_tar(archive, wrapper, limit)? {
        return bare_entries(archive, wrapper, limit, stopper);
    }

    let listed = |entry: &crate::tar::TarEntry| crate::pipeline::entry::Entry { name: entry.name.clone(), size: entry.size, meta: entry.meta.clone(), detail: crate::pipeline::entry::EntryDetail::Tar(crate::pipeline::entry::TarDetail { typeflag: entry.kind.to_byte(), linkname: entry.linkname.clone(), uname: entry.uname.clone(), gname: entry.gname.clone(), devmajor: entry.devmajor, devminor: entry.devminor, sparse: entry.sparse.is_some() }) };
    let mut out = Vec::new();

    // A plain tar is a file, so the data between its headers can be stepped
    // over. A compressed one has to be decoded to reach the next header.
    if wrapper == Wrapper::None {
        let file = crate::utils::io::open(archive)?;
        let len = file.metadata()?.len();
        let mut reader = TarReader::new(BufReader::with_capacity(COPY_BUF, file)).within(limit);
        while let Some(entry) = reader.next_entry()? {
            stopper.check()?;
            out.push(listed(&entry));
            step_over(&mut reader, &entry, len)?;
        }
        return Ok(out);
    }

    let mut reader = TarReader::new(stopper.watch(wrapper.stream(BufReader::with_capacity(COPY_BUF, crate::utils::io::open(archive)?), limit)?)).within(limit);
    while let Some(entry) = reader.next_entry()? {
        out.push(listed(&entry));
        reader.skip_data(&entry)?;
    }
    read_out(reader.into_inner())?;
    Ok(out)
}

/// Read what is left of a decompressor once the tar inside it has ended.
///
/// A tar ends at its marker, but the stream around it goes on: padding, and
/// then the checksum and sizes the wrapper closes with. Those are only
/// checked when the decoder reaches them, so stopping at the marker would
/// let a damaged tail go unnoticed.
fn read_out<R: Read>(mut rest: R) -> Result<()> {
    let mut chunk = vec![0u8; COPY_BUF];
    while fill(&mut rest, &mut chunk)? > 0 {}
    Ok(())
}

/// Move past an entry's data in a tar `len` bytes long without reading it.
fn step_over<R: Read + std::io::Seek>(reader: &mut TarReader<R>, entry: &crate::tar::TarEntry, len: u64) -> Result<()> {
    reader.seek_past(entry)?;
    if reader.position() > len {
        return Err(Error::malformed(format!("tar entry {:?} ends early", entry.name)));
    }
    Ok(())
}

struct Scanned {
    name: String,
    size: u64,
    stored: u64,
    offset: u64,
    kind: Kind,
    linkname: String,
    meta: crate::platform::EntryMeta,
    sparse: Option<crate::tar::sparse::Map>,
}

fn scanned(entry: &crate::tar::TarEntry) -> Scanned {
    let mut name = entry.name.clone();
    if entry.entry_kind() == EntryKind::Directory && !name.ends_with('/') {
        name.push('/');
    }

    Scanned { name, size: if entry.kind.carries_data() { entry.size } else { 0 }, stored: if entry.kind.carries_data() { entry.stored_size() } else { 0 }, offset: entry.data_offset, kind: entry.kind, linkname: entry.linkname.clone(), meta: entry.meta.clone(), sparse: entry.sparse.clone() }
}

fn scan<R: Read>(plain: R) -> Result<Vec<Scanned>> {
    let mut reader = TarReader::new(plain);
    let mut found = Vec::new();

    while let Some(entry) = reader.next_entry()? {
        found.push(scanned(&entry));
        reader.skip_data(&entry)?;
    }

    Ok(found)
}

/// [`scan`] for a tar that can be sought in: only its headers are read.
fn scan_at(access: Access<'_>, stopper: &Stopper) -> Result<Vec<Scanned>> {
    let len = access.len()?;
    let mut reader = TarReader::new(access.open()?);
    let mut found = Vec::new();

    while let Some(entry) = reader.next_entry()? {
        stopper.check()?;
        found.push(scanned(&entry));
        step_over(&mut reader, &entry, len)?;
    }

    Ok(found)
}
