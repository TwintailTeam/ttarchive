pub(crate) mod create;
pub mod entry;
pub mod extract;
pub(crate) mod layout;
pub(crate) mod output;
pub(crate) mod pool;
pub mod sevenz;
pub mod tarball;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::codecs::Level;
use crate::crypto::{Encryption, Password};
use crate::platform::accounts::Accounts;
use crate::platform::policy::NamePolicy;
use crate::platform::{EntryMeta, mode, sys};
use crate::utils::error::Result;
use crate::utils::limits::MemoryLimit;

/// What to do about an entry that would write outside the destination.
///
/// This covers names that climb out, absolute paths, links that point outside,
/// and anything that would land beneath a symbolic link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnsafeEntries {
    /// Stop the extraction. The default.
    #[default]
    Refuse,

    /// Pass over the entry and extract the rest, counting it in
    /// [`ExtractSummary::refused`].
    Skip,
}

/// What to do when an extracted file is already there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Overwrite {
    /// Replace it. The default.
    #[default]
    Always,
    /// Keep it and count the entry in [`ExtractSummary::skipped`].
    ///
    /// A file standing where a directory is needed still stops the extraction.
    Never,
    /// Stop the extraction.
    Error,
}

/// Who owns the extracted files.
///
/// Only root on Unix can give files away. Whatever the system refuses is still
/// extracted and counted in [`ExtractSummary::owners_not_restored`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ownership {
    /// The extracting user. The default.
    #[default]
    Ignore,

    /// The user and group numbers the archive recorded.
    Ids,

    /// The user and group names the archive recorded, looked up on this system.
    ///
    /// Falls back to the recorded numbers for a name the system does not know.
    Names,
}

/// The settings that control an extraction.
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    /// How strictly entry names are judged.
    pub name_policy: NamePolicy,

    /// What to do when an extracted file is already there.
    pub overwrite: Overwrite,

    /// Restore recorded permissions. On by default.
    ///
    /// Mode bits on Unix, the read-only attribute on Windows. Setuid and setgid
    /// are restored only together with the owner they belong to.
    pub preserve_permissions: bool,

    /// Restore the recorded modified and last-accessed times. On by default.
    ///
    /// Symbolic links are left alone.
    pub preserve_timestamps: bool,

    /// Whose files the extracted ones become. See [`Ownership`].
    pub ownership: Ownership,

    /// Recreate symbolic links. When false, they are skipped.
    pub restore_symlinks: bool,

    /// How many worker threads to use. `None` uses every core, `Some(1)` one.
    pub threads: Option<usize>,

    /// What to do about an entry that would write outside the destination.
    pub unsafe_entries: UnsafeEntries,

    /// Drop this many leading directories from every name.
    ///
    /// An entry left with no name is counted in [`ExtractSummary::skipped`].
    pub strip_components: usize,

    /// Drop the leading directory, but only if every entry shares it.
    ///
    /// Adds to [`ExtractOptions::strip_components`].
    pub strip_root: bool,

    /// Extract only these entries. Empty means all of them.
    ///
    /// Naming a directory takes everything inside it. Names that match nothing
    /// are ignored.
    pub selection: Vec<String>,

    /// The password for an encrypted archive.
    pub password: Option<Password>,

    /// Stop with [`crate::Error::Cancelled`] when this turns true.
    ///
    /// Files already written stay on disk.
    pub cancel: Option<Arc<AtomicBool>>,

    /// The most memory, in bytes, one decoder or header may ask for. 1 GiB by
    /// default; `None` removes the limit.
    ///
    /// More than that fails with [`crate::Error::MemoryLimit`]. Decoders running
    /// side by side are each allowed it.
    pub memory_limit: Option<u64>,
}

impl Default for ExtractOptions {
    fn default() -> Self { ExtractOptions { name_policy: NamePolicy::default(), overwrite: Overwrite::default(), preserve_permissions: true, preserve_timestamps: true, ownership: Ownership::default(), restore_symlinks: true, threads: None, unsafe_entries: UnsafeEntries::default(), strip_components: 0, strip_root: false, selection: Vec::new(), password: None, cancel: None, memory_limit: Some(MemoryLimit::DEFAULT_BYTES) } }
}

impl ExtractOptions {
    pub(crate) fn memory(&self) -> MemoryLimit { MemoryLimit::new(self.memory_limit) }
}

/// The settings that control archive creation.
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// The compression effort.
    pub level: Level,

    /// Which method to compress each entry with.
    ///
    /// `None` means Deflate for a ZIP and LZMA2 for a 7z. See
    /// [`Archive::set_method`](crate::Archive::set_method).
    pub method: Option<crate::codecs::Method>,

    /// Rewrite the data with this filter before compressing it. 7z only.
    ///
    /// See [`Archive::set_filter`](crate::Archive::set_filter).
    pub filter: Option<crate::codecs::xz::encode::Filter>,

    /// Store symbolic links as links rather than copying their targets.
    pub store_symlinks: bool,

    /// Descend into directories instead of storing only what was named.
    pub recursive: bool,

    /// How many worker threads to use. `None` uses every core.
    ///
    /// The contents of the archive do not depend on it. Memory grows with it, up
    /// to about 2 GiB.
    pub threads: Option<usize>,

    /// A comment to store in the archive. ZIP only.
    pub comment: Vec<u8>,

    /// Store long runs of zeros as holes instead of as bytes. Tar only.
    pub sparse: bool,

    /// Split the output into volumes of at most this many bytes.
    ///
    /// See [`Archive::set_volume_size`](crate::Archive::set_volume_size).
    pub volume_size: Option<u64>,

    /// Encrypt with this password. `None` writes a plain archive.
    pub password: Option<Password>,

    /// Which encryption scheme to use when `password` is set.
    pub encryption: Encryption,

    /// Stop with [`crate::Error::Cancelled`] when this turns true.
    ///
    /// What had been written of the archive is removed.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for CreateOptions {
    fn default() -> Self { CreateOptions { level: Level::default(), method: None, filter: None, store_symlinks: true, recursive: true, threads: None, comment: Vec::new(), sparse: false, volume_size: None, password: None, encryption: Encryption::default(), cancel: None } }
}

/// What an extraction produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractSummary {
    /// Files written.
    pub files: u64,

    /// Directories created.
    pub directories: u64,

    /// Symbolic links created.
    pub symlinks: u64,

    /// Hard links created. Tar only, as ZIP and 7z have no hard link entry.
    pub hardlinks: u64,

    /// Device nodes, fifos and sockets that were passed over.
    pub specials: u64,

    /// Entries skipped under [`Overwrite::Never`] or stripped to no name.
    pub skipped: u64,

    /// Entries passed over as unsafe under [`UnsafeEntries::Skip`].
    pub refused: u64,

    /// Files deleted because the archive marked them removed. 7z only.
    pub deleted: u64,

    /// Entries whose recorded owner could not be given back.
    ///
    /// Always zero under [`Ownership::Ignore`].
    pub owners_not_restored: u64,

    /// Uncompressed bytes written.
    pub bytes: u64,

    /// Every file the extraction read, in order.
    pub volumes: Vec<std::path::PathBuf>,
}

/// What archive creation produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreateSummary {
    /// Files stored.
    pub files: u64,

    /// Directories stored.
    pub directories: u64,

    /// Symbolic links stored as links.
    pub symlinks: u64,

    /// Files stored as a link to an earlier entry. Always zero on Windows.
    pub hardlinks: u64,

    /// Device nodes, fifos and sockets left out.
    pub specials: u64,

    /// Uncompressed bytes read.
    pub bytes: u64,

    /// The size of the finished archive, counting every volume.
    pub archive_size: u64,

    /// Volumes written. `1` for an ordinary single file.
    pub volumes: u32,
}

pub(crate) struct Restore {
    permissions: bool,
    timestamps: bool,
    ownership: Ownership,
    accounts: Accounts,
    refused: AtomicU64,
}

impl Restore {
    pub(crate) fn new(options: &ExtractOptions) -> Self { Restore { permissions: options.preserve_permissions, timestamps: options.preserve_timestamps, ownership: options.ownership, accounts: if options.ownership == Ownership::Names { Accounts::load() } else { Accounts::default() }, refused: AtomicU64::new(0) } }

    pub(crate) fn anything(&self) -> bool { self.permissions || self.timestamps || self.ownership != Ownership::Ignore }

    pub(crate) fn apply(&self, path: &Path, meta: &EntryMeta) -> Result<()> {
        let mut withheld = mode::S_ISUID | mode::S_ISGID;
        if self.ownership != Ownership::Ignore {
            let (uid, gid) = self.owner(meta);
            if !sys::apply_owner(path, meta, uid, gid)? {
                self.refused.fetch_add(1, Ordering::Relaxed);
            } else {
                if uid.is_some() {
                    withheld &= !mode::S_ISUID;
                }
                if gid.is_some() {
                    withheld &= !mode::S_ISGID;
                }
            }
        }
        if self.timestamps {
            sys::apply_times(path, meta)?;
        }
        if self.permissions {
            sys::apply_permissions_without(path, meta, withheld)?;
        }
        Ok(())
    }

    pub(crate) fn refused(&self) -> u64 { self.refused.load(Ordering::Relaxed) }

    fn owner(&self, meta: &EntryMeta) -> (Option<u32>, Option<u32>) {
        match self.ownership {
            Ownership::Ignore => (None, None),
            Ownership::Ids => (meta.uid, meta.gid),
            Ownership::Names => (meta.user.as_deref().and_then(|name| self.accounts.user_id(name)).or(meta.uid), meta.group.as_deref().and_then(|name| self.accounts.group_id(name)).or(meta.gid)),
        }
    }
}

pub(crate) struct Stopper {
    flag: Option<Arc<AtomicBool>>,
}

impl Stopper {
    pub(crate) fn new(options: &ExtractOptions) -> Self { Stopper { flag: options.cancel.clone() } }

    pub(crate) fn of(options: &CreateOptions) -> Self { Stopper { flag: options.cancel.clone() } }

    pub(crate) fn flag(&self) -> Option<Arc<AtomicBool>> { self.flag.clone() }

    pub(crate) fn never() -> Self { Stopper { flag: None } }

    #[inline]
    pub(crate) fn asked_to_stop(&self) -> bool { self.flag.as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed)) }

    pub(crate) fn watch<T>(&self, inner: T) -> Watched<'_, T> { Watched { inner, stopper: self } }

    #[inline]
    pub(crate) fn check(&self) -> Result<()> {
        if self.asked_to_stop() {
            return Err(crate::utils::error::Error::Cancelled);
        }
        Ok(())
    }
}

pub(crate) struct Watched<'a, T> {
    inner: T,
    stopper: &'a Stopper,
}

impl<T> Watched<'_, T> {
    pub(crate) fn into_inner(self) -> T { self.inner }
}

impl<T: std::io::Read> std::io::Read for Watched<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stopper.check()?;
        self.inner.read(buf)
    }
}

impl<T: std::io::Write> std::io::Write for Watched<'_, T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stopper.check()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> { self.inner.flush() }
}

impl<T: std::io::Seek> std::io::Seek for Watched<'_, T> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> { self.inner.seek(to) }
}

pub(crate) const MEMORY_BUDGET: u64 = 64 * 1024 * 1024;

const PACKING_PER_THREAD: u64 = 128 << 20;

const PACKING_BUDGET_MAX: u64 = 2 << 30;

pub(crate) fn packing_workers(threads: usize, each: u64) -> usize {
    let budget = (threads as u64 * PACKING_PER_THREAD).clamp(512 << 20, PACKING_BUDGET_MAX);
    ((budget / each.max(1)).max(1) as usize).min(threads)
}

pub(crate) fn lzma2_workers(threads: usize, level: crate::codecs::Level, stream: usize, longest: u64) -> usize {
    use crate::codecs::lzma::{encode, lzma2};

    let block = (lzma2::block_size(encode::dictionary_at(stream, level)) as u64).min(longest.max(1));
    packing_workers(threads, block + block / 2 + encode::encoder_memory(crate::utils::io::at_most(usize::MAX, block), level) as u64)
}

pub(crate) fn thread_count(requested: Option<usize>, work_items: usize) -> usize {
    let available = std::thread::available_parallelism().map_or(1, |n| n.get());
    let want = requested.unwrap_or(available).max(1);
    want.min(available.max(1)).min(work_items.max(1))
}
