//! Read and write ZIP, 7z and tar archives. No dependencies.
//!
//! Point [`Archive`] at a path, set any options, then call
//! [`create_from`](Archive::create_from) or [`extract_to`](Archive::extract_to).
//!
//! ```no_run
//! use ttarchive::Archive;
//!
//! Archive::new("photos.tar.gz").create_from(["holiday"])?;
//! Archive::new("photos.tar.gz").extract_to("out")?;
//! # Ok::<(), ttarchive::Error>(())
//! ```
//!
//! The format is detected automatically: reading uses the file's magic bytes,
//! writing uses its name. [`set_type`](Archive::set_type) overrides both.
//!
//! Extraction is safe by default. Every entry name is checked before any byte
//! is written, so no archive can place files outside the destination.
//!
//! [`ArchiveType`] lists the formats. [`ExtractOptions`] and [`CreateOptions`]
//! list the settings.

#![warn(missing_docs)]
#![allow(clippy::chunks_exact_to_as_chunks, reason = "the digest, CRC and AES loops are measured hot paths and as_chunks changes their codegen")]
#[doc(hidden)]
pub mod codecs;
#[doc(hidden)]
pub mod crypto;
#[doc(hidden)]
pub mod pipeline;
#[doc(hidden)]
pub mod platform;
#[doc(hidden)]
pub mod sevenz;
#[doc(hidden)]
pub mod tar;
#[doc(hidden)]
pub mod utils;
#[doc(hidden)]
pub mod zip;

use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use codecs::xz::encode::Filter;
pub use codecs::{Level, Method};
pub use crypto::{Encryption as EncryptionMethod, Password};
pub use pipeline::entry::{Entry, EntryDetail, ZipDetail};
pub use pipeline::{CreateOptions, CreateSummary, ExtractOptions, ExtractSummary, Overwrite, Ownership, UnsafeEntries, tarball::Wrapper};
pub use platform::policy::NamePolicy;
pub use utils::error::{Error, Result};
pub use utils::progress::{Operation, ProgressCallback, ProgressUpdate};

use utils::progress::Reporter;

/// A format this crate can read, and in most cases write.
///
/// [`ArchiveType::ALL`] lists them all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArchiveType {
    /// PKWARE ZIP.
    Zip,
    /// A plain, uncompressed tar.
    Tar,
    /// A tar compressed with gzip.
    TarGz,
    /// A tar compressed with bzip2.
    TarBz2,
    /// A tar compressed with xz.
    TarXz,
    /// A tar compressed with Zstandard.
    TarZst,
    /// A tar compressed with LZ4.
    TarLz4,
    /// A tar compressed with raw LZMA.
    TarLzma,
    /// A tar compressed with Unix compress. Read only.
    TarZ,
    /// A tar compressed with lzip.
    TarLz,
    /// 7-Zip.
    SevenZ,
}

const ZIP_SUFFIXES: [&str; 18] = [".zip", ".zipx", ".krzip", ".gf", ".jar", ".war", ".ear", ".apk", ".epub", ".odt", ".ods", ".odp", ".docx", ".xlsx", ".pptx", ".whl", ".crx", ".xpi"];

const TARBALL_SUFFIXES: [(&str, ArchiveType); 23] = [
    (".tar.gz", ArchiveType::TarGz),
    (".tar.gzip", ArchiveType::TarGz),
    (".tar.bz2", ArchiveType::TarBz2),
    (".tar.bz", ArchiveType::TarBz2),
    (".tar.xz", ArchiveType::TarXz),
    (".tar.zst", ArchiveType::TarZst),
    (".tar.zstd", ArchiveType::TarZst),
    (".tar.lz4", ArchiveType::TarLz4),
    (".tar.lzma", ArchiveType::TarLzma),
    (".tar.lz", ArchiveType::TarLz),
    (".tar.z", ArchiveType::TarZ),
    (".tgz", ArchiveType::TarGz),
    (".taz", ArchiveType::TarGz),
    (".tbz2", ArchiveType::TarBz2),
    (".tbz", ArchiveType::TarBz2),
    (".tb2", ArchiveType::TarBz2),
    (".txz", ArchiveType::TarXz),
    (".tzst", ArchiveType::TarZst),
    (".tlz4", ArchiveType::TarLz4),
    (".tlz", ArchiveType::TarLzma),
    (".tz", ArchiveType::TarZ),
    (".tarz", ArchiveType::TarZ),
    (".tar", ArchiveType::Tar),
];

impl ArchiveType {
    /// Every format this build knows, writable or not.
    pub const ALL: [ArchiveType; 11] = [ArchiveType::Zip, ArchiveType::Tar, ArchiveType::TarGz, ArchiveType::TarBz2, ArchiveType::TarXz, ArchiveType::TarZst, ArchiveType::TarLz4, ArchiveType::TarLzma, ArchiveType::TarZ, ArchiveType::TarLz, ArchiveType::SevenZ];

    /// The usual extension for this format, dot included.
    pub fn extension(self) -> &'static str {
        match self {
            ArchiveType::Zip => ".zip",
            ArchiveType::Tar => ".tar",
            ArchiveType::TarGz => ".tar.gz",
            ArchiveType::TarBz2 => ".tar.bz2",
            ArchiveType::TarXz => ".tar.xz",
            ArchiveType::TarZst => ".tar.zst",
            ArchiveType::TarLz4 => ".tar.lz4",
            ArchiveType::TarLzma => ".tar.lzma",
            ArchiveType::TarZ => ".tar.Z",
            ArchiveType::TarLz => ".tar.lz",
            ArchiveType::SevenZ => ".7z",
        }
    }

    /// Identify the format from a file name.
    ///
    /// Shorthands such as `.tgz` and volume names such as `.7z.001` and `.z01` are
    /// recognized.
    pub fn from_extension(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();

        if let Some((stem, digits)) = name.rsplit_once('.')
            && digits.len() >= 3
            && digits.bytes().all(|b| b.is_ascii_digit())
            && stem.ends_with(".7z")
        {
            return Some(ArchiveType::SevenZ);
        }

        for (suffix, kind) in TARBALL_SUFFIXES {
            if name.len() > suffix.len() && name.ends_with(suffix) {
                return Some(kind);
            }
        }

        let last = name.rsplit_once('.')?.1;
        if last == "7z" {
            return Some(ArchiveType::SevenZ);
        }
        if let Some(digits) = last.strip_prefix('z')
            && digits.len() >= 2
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(ArchiveType::Zip);
        }
        ZIP_SUFFIXES.iter().any(|suffix| suffix[1..] == *last).then_some(ArchiveType::Zip)
    }

    /// Every suffix for this format, the usual spelling first.
    pub fn extensions(self) -> Vec<&'static str> {
        if self == ArchiveType::Zip {
            return ZIP_SUFFIXES.to_vec();
        }
        if self == ArchiveType::SevenZ {
            return vec![".7z"];
        }

        let mut found: Vec<&'static str> = TARBALL_SUFFIXES.iter().filter(|(_, kind)| *kind == self).map(|(suffix, _)| *suffix).collect();

        let canonical = self.extension();
        if let Some(at) = found.iter().position(|s| s.eq_ignore_ascii_case(canonical)) {
            found.swap(0, at);
        }
        found
    }

    /// Identify the format from the leading bytes of a file.
    ///
    /// A bare tar needs at least 265 bytes. Any compressed file is reported as the
    /// tarball of its compression.
    pub fn from_magic(prefix: &[u8]) -> Option<Self> {
        if zip::is_zip(prefix) {
            return Some(ArchiveType::Zip);
        }
        if sevenz::is_sevenz(prefix) {
            return Some(ArchiveType::SevenZ);
        }
        if codecs::gzip::is_gzip(prefix) {
            return Some(ArchiveType::TarGz);
        }
        if prefix.starts_with(b"BZh") {
            return Some(ArchiveType::TarBz2);
        }
        if prefix.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
            return Some(ArchiveType::TarXz);
        }
        if prefix.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            return Some(ArchiveType::TarZst);
        }
        if codecs::lz4::is_lz4(prefix) {
            return Some(ArchiveType::TarLz4);
        }
        if prefix.starts_with(b"LZIP") {
            return Some(ArchiveType::TarLz);
        }
        if prefix.starts_with(&[0x1f, 0x9d]) {
            return Some(ArchiveType::TarZ);
        }
        if tar::is_tar(prefix) {
            return Some(ArchiveType::Tar);
        }
        None
    }

    /// Whether this build can write this format, not just read it.
    pub fn can_write(self) -> bool {
        match self.dispatch() {
            Dispatch::Zip | Dispatch::SevenZ => true,
            Dispatch::Tarball(wrapper) => wrapper.can_write(),
        }
    }

    fn dispatch(self) -> Dispatch {
        Dispatch::Tarball(match self {
            ArchiveType::Zip => return Dispatch::Zip,
            ArchiveType::SevenZ => return Dispatch::SevenZ,
            ArchiveType::Tar => Wrapper::None,
            ArchiveType::TarGz => Wrapper::Gzip,
            ArchiveType::TarBz2 => Wrapper::Bzip2,
            ArchiveType::TarXz => Wrapper::Xz,
            ArchiveType::TarZst => Wrapper::Zstd,
            ArchiveType::TarLz4 => Wrapper::Lz4,
            ArchiveType::TarLzma => Wrapper::Lzma,
            ArchiveType::TarZ => Wrapper::Compress,
            ArchiveType::TarLz => Wrapper::Lzip,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dispatch {
    Zip,
    SevenZ,
    Tarball(Wrapper),
}

/// An archive, named by its path.
///
/// Nothing is opened until it is extracted, created or listed.
pub struct Archive {
    path: PathBuf,
    kind: Option<ArchiveType>,
    extract_options: ExtractOptions,
    create_options: CreateOptions,
    callback: Option<Arc<dyn ProgressCallback>>,
}

impl Archive {
    /// Name the archive at `path`. Nothing is opened yet.
    pub fn new(path: impl Into<PathBuf>) -> Self { Archive { path: path.into(), kind: None, extract_options: ExtractOptions::default(), create_options: CreateOptions::default(), callback: None } }

    /// Use this format instead of detecting one.
    pub fn set_type(mut self, kind: ArchiveType) -> Self {
        self.kind = Some(kind);
        self
    }

    /// The compression effort. Defaults to [`Level::Default`].
    pub fn set_level(mut self, level: Level) -> Self {
        self.create_options.level = level;
        self
    }

    /// Compress each entry with this method.
    ///
    /// ZIP defaults to [`Method::Deflate`], which every reader knows, and stores
    /// entries that do not shrink. 7z defaults to LZMA2.
    ///
    /// Fails with [`Error::Unsupported`] for a tarball, for a method
    /// [`Method::can_encode`] rejects, and for [`Method::Zstd`] or [`Method::Xz`]
    /// in a 7z.
    pub fn set_method(mut self, method: Method) -> Self {
        self.create_options.method = Some(method);
        self
    }

    /// Rewrite the data with this filter before compressing it. 7z only.
    ///
    /// Applies to every file. Extraction undoes it.
    ///
    /// Fails with [`Error::Unsupported`] for ZIP and tar, and for a delta distance
    /// outside 1 to 256.
    pub fn set_filter(mut self, filter: Filter) -> Self {
        self.create_options.filter = Some(filter);
        self
    }

    /// How many worker threads to use, for both reading and writing.
    ///
    /// `None`, the default, uses every core.
    pub fn set_threads(mut self, threads: Option<usize>) -> Self {
        self.extract_options.threads = threads;
        self.create_options.threads = threads;
        self
    }

    /// Split the new archive into volumes of at most `bytes` each.
    ///
    /// A ZIP becomes `name.z01`, `name.z02` and so on, ending in `name.zip`, with
    /// volumes of 64 KiB to 4 GiB. A 7z becomes `name.7z.001`, `name.7z.002` and
    /// so on, with volumes of at least 64 KiB.
    ///
    /// Tar has no volumes and fails with [`Error::Unsupported`].
    pub fn set_volume_size(mut self, bytes: u64) -> Self {
        self.create_options.volume_size = Some(bytes);
        self
    }

    /// Extract only these entries.
    ///
    /// Naming a directory takes everything inside it. Names that match nothing are
    /// ignored.
    pub fn set_selection(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.extract_options.selection = names.into_iter().map(Into::into).collect();
        self
    }

    /// Encrypt with this password when writing, decrypt with it when reading.
    ///
    /// A 7z hides its file names too. Tar cannot be encrypted and fails with
    /// [`Error::Unsupported`].
    pub fn set_password(mut self, password: impl Into<Password>) -> Self {
        let password = password.into();
        self.extract_options.password = Some(password.clone());
        self.create_options.password = Some(password);
        self
    }

    /// Which encryption scheme to use when a password is set.
    ///
    /// Defaults to [`EncryptionMethod::Aes256`], the only one 7z accepts.
    pub fn set_encryption(mut self, encryption: EncryptionMethod) -> Self {
        self.create_options.encryption = encryption;
        self
    }

    /// What to do about an entry that would write outside the destination.
    ///
    /// Defaults to [`UnsafeEntries::Refuse`].
    pub fn set_unsafe_entries(mut self, policy: UnsafeEntries) -> Self {
        self.extract_options.unsafe_entries = policy;
        self
    }

    /// Drop `count` leading directories from every name while extracting.
    ///
    /// An entry left with no name is counted in [`ExtractSummary::skipped`].
    pub fn set_strip_components(mut self, count: usize) -> Self {
        self.extract_options.strip_components = count;
        self
    }

    /// Drop the leading directory, but only if every entry shares it.
    ///
    /// Adds to [`Archive::set_strip_components`].
    pub fn set_strip_root(mut self, strip: bool) -> Self {
        self.extract_options.strip_root = strip;
        self
    }

    /// Store long runs of zeros as holes instead of as bytes. Off by default.
    ///
    /// Tar only. ZIP and 7z fail with [`Error::Unsupported`].
    pub fn set_sparse(mut self, sparse: bool) -> Self {
        self.create_options.sparse = sparse;
        self
    }

    /// Recreate symbolic links while extracting. On by default.
    pub fn set_restore_symlinks(mut self, restore: bool) -> Self {
        self.extract_options.restore_symlinks = restore;
        self
    }

    /// Restore recorded permissions while extracting. On by default.
    pub fn set_preserve_permissions(mut self, preserve: bool) -> Self {
        self.extract_options.preserve_permissions = preserve;
        self
    }

    /// Restore recorded times while extracting. On by default.
    pub fn set_preserve_timestamps(mut self, preserve: bool) -> Self {
        self.extract_options.preserve_timestamps = preserve;
        self
    }

    /// Who owns the extracted files. Defaults to [`Ownership::Ignore`].
    pub fn set_ownership(mut self, ownership: Ownership) -> Self {
        self.extract_options.ownership = ownership;
        self
    }

    /// What to do when an extracted file is already there.
    pub fn set_overwrite(mut self, overwrite: Overwrite) -> Self {
        self.extract_options.overwrite = overwrite;
        self
    }

    /// The most memory, in bytes, one decoder or header may ask for.
    ///
    /// Defaults to 1 GiB; `None` removes the limit. See
    /// [`ExtractOptions::memory_limit`].
    pub fn set_memory_limit(mut self, bytes: Option<u64>) -> Self {
        self.extract_options.memory_limit = bytes;
        self
    }

    /// Stop with [`Error::Cancelled`] when `flag` turns true.
    ///
    /// Extracted files stay on disk. An unfinished new archive is removed.
    pub fn with_cancel(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.extract_options.cancel = Some(flag.clone());
        self.create_options.cancel = Some(flag);
        self
    }

    /// Use these extraction options, replacing anything set so far.
    pub fn with_extract_options(mut self, options: ExtractOptions) -> Self {
        self.extract_options = options;
        self
    }

    /// Use these creation options, replacing anything set so far.
    pub fn with_create_options(mut self, options: CreateOptions) -> Self {
        self.create_options = options;
        self
    }

    /// Call `callback` as work progresses.
    ///
    /// It runs on worker threads and is throttled, so not every file is reported.
    pub fn on_progress(mut self, callback: impl Fn(&ProgressUpdate<'_>) + Send + Sync + 'static) -> Self {
        self.callback = Some(Arc::new(callback));
        self
    }

    /// As [`Archive::on_progress`], for a callback that is already shared.
    pub fn with_progress(mut self, callback: Arc<dyn ProgressCallback>) -> Self {
        self.callback = Some(callback);
        self
    }

    /// The path this archive was named with.
    pub fn path(&self) -> &Path { &self.path }

    /// List the archive's entries without extracting them.
    ///
    /// A compressed tarball has to be decompressed in full to be listed. A
    /// compressed file that holds no tar is listed as one entry.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let kind = self.resolve_for_read()?;

        match kind.dispatch() {
            Dispatch::Tarball(wrapper) => pipeline::tarball::entries_watched(&self.path, wrapper, self.extract_options.memory(), &pipeline::Stopper::new(&self.extract_options)),
            Dispatch::SevenZ => pipeline::sevenz::entries_within(&self.path, self.extract_options.password.as_ref(), self.extract_options.memory()),
            Dispatch::Zip => {
                let volumes = zip::VolumeSet::discover(&self.path)?;
                let reader = zip::ZipReader::with_layout(volumes.open()?, volumes.layout().clone())?;
                Ok(reader.entries().to_vec())
            }
        }
    }

    /// The uncompressed size of every file in the archive, added up.
    pub fn unpacked_size(&self) -> Result<u64> { Ok(self.entries()?.iter().filter(|entry| entry.is_file()).map(|entry| entry.size).sum()) }

    /// Every file this archive is spread across, in order.
    pub fn volumes(&self) -> Result<Vec<PathBuf>> {
        let kind = self.resolve_for_read()?;

        match kind.dispatch() {
            Dispatch::Zip => Ok(zip::VolumeSet::discover(&self.path)?.paths().to_vec()),
            Dispatch::SevenZ => Ok(sevenz::SevenZReader::open_within(&self.path, self.extract_options.password.clone(), self.extract_options.memory())?.volumes()),
            Dispatch::Tarball(_) => Ok(vec![self.path.clone()]),
        }
    }

    /// Extract into a new directory named after the archive.
    ///
    /// A compressed file that holds no archive, such as `notes.txt.gz`, is written
    /// beside it as `notes.txt` instead.
    pub fn extract(self) -> Result<ExtractSummary> {
        if let Dispatch::Tarball(wrapper) = self.resolve_for_read()?.dispatch()
            && pipeline::tarball::is_bare(&self.path, wrapper, self.extract_options.memory())?
        {
            let beside = self.path.parent().filter(|parent| !parent.as_os_str().is_empty()).map_or_else(|| PathBuf::from("."), Path::to_path_buf);
            return self.extract_to(beside);
        }

        let dest = self.default_destination();
        self.extract_to(dest)
    }

    fn default_destination(&self) -> PathBuf {
        let name = self.path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let lower = name.to_ascii_lowercase();

        let mut kept = name.len();
        if let Some((stem, digits)) = lower.rsplit_once('.')
            && digits.len() >= 3
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            kept = stem.len();
        }

        let known = TARBALL_SUFFIXES.iter().map(|(suffix, _)| *suffix).chain(ZIP_SUFFIXES).chain([".7z"]);
        match known.filter(|suffix| lower[..kept].ends_with(suffix) && kept > suffix.len()).map(str::len).max() {
            Some(suffix) => kept -= suffix,
            None => kept = lower[..kept].rfind('.').filter(|at| *at > 0).unwrap_or(kept),
        }

        let stem = if kept == name.len() || kept == 0 { format!("{name}.extracted") } else { name[..kept].to_owned() };
        self.path.with_file_name(stem)
    }

    /// Extract into `dest`, creating it if it is not there.
    ///
    /// Nothing is ever written outside `dest`.
    pub fn extract_to(self, dest: impl AsRef<Path>) -> Result<ExtractSummary> {
        let kind = self.resolve_for_read()?;
        let reporter = self.reporter(Operation::Extract);

        match kind.dispatch() {
            Dispatch::Zip => pipeline::extract::extract(&self.path, dest.as_ref(), &self.extract_options, &reporter),
            Dispatch::SevenZ => pipeline::sevenz::extract(&self.path, dest.as_ref(), &self.extract_options, &reporter),
            Dispatch::Tarball(wrapper) => pipeline::tarball::extract(&self.path, dest.as_ref(), wrapper, &self.extract_options, &reporter),
        }
    }

    /// Create the archive from everything in the current directory.
    pub fn create(self) -> Result<CreateSummary> {
        let entries: Vec<PathBuf> = std::fs::read_dir(".")?.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        self.create_from(entries)
    }

    /// Create the archive from `inputs`.
    ///
    /// Directories are stored with everything inside them, except the archive
    /// itself.
    ///
    /// A single file is written under a temporary name and renamed when complete,
    /// so a failure leaves an existing archive untouched. Volumes are written in
    /// place and overwrite an earlier set.
    pub fn create_from<I: IntoIterator<Item = P>, P: AsRef<Path>>(self, inputs: I) -> Result<CreateSummary> {
        let kind = self.resolve_for_write()?;
        let reporter = self.reporter(Operation::Create);

        match kind.dispatch() {
            Dispatch::Zip => pipeline::create::create(&self.path, inputs, &self.create_options, &reporter),
            Dispatch::SevenZ => pipeline::sevenz::create(&self.path, inputs, &self.create_options, &reporter),
            Dispatch::Tarball(wrapper) => pipeline::tarball::create(&self.path, inputs, wrapper, &self.create_options, &reporter),
        }
    }

    fn reporter(&self, operation: Operation) -> Reporter {
        match &self.callback {
            Some(cb) => Reporter::new(Arc::clone(cb), operation),
            None => Reporter::disabled(),
        }
    }

    fn resolve_for_read(&self) -> Result<ArchiveType> {
        if let Some(kind) = self.kind {
            return Ok(kind);
        }

        let mut prefix = [0u8; 512];
        if let Ok(mut file) = std::fs::File::open(&self.path) {
            use std::io::Read;
            let mut filled = 0usize;
            while filled < prefix.len() {
                match file.read(&mut prefix[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if let Some(kind) = ArchiveType::from_magic(&prefix[..filled]) {
                return Ok(kind);
            }
        }

        if let Some(kind) = ArchiveType::from_extension(&self.path) {
            return Ok(kind);
        }

        if self.path.is_file() && self.path.extension().is_some_and(|suffix| suffix.eq_ignore_ascii_case("lzma")) {
            return Ok(ArchiveType::TarLzma);
        }

        if self.path.is_file() && sevenz::starts_late(&self.path) {
            return Ok(ArchiveType::SevenZ);
        }

        if self.path.exists() {
            return Err(Error::UnknownFormat { path: Some(self.path.clone()) });
        }
        Err(Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, format!("{}: no such archive", self.path.display()))))
    }

    fn resolve_for_write(&self) -> Result<ArchiveType> { self.kind.or_else(|| ArchiveType::from_extension(&self.path)).ok_or_else(|| Error::UnknownFormat { path: Some(self.path.clone()) }) }
}

impl std::fmt::Debug for Archive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Archive").field("path", &self.path).field("kind", &self.kind).field("progress", &self.callback.is_some()).finish() }
}
