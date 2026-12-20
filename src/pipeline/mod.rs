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
/// That means a name containing `..`, an absolute path or a drive letter, a
/// symbolic link pointing somewhere outside, a hard link to a file that lies
/// behind a symbolic link, or an entry of any name that would land beneath a
/// symbolic link, whether the link came from the archive or stood in the
/// destination already. Nothing is written through a link either way.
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
    /// A file standing where the archive needs a directory is kept too, and
    /// stops the extraction: nothing below it could be written otherwise.
    Never,
    /// Stop the extraction.
    Error,
}

/// Who owns the extracted files.
///
/// Tar records an owner and group for every entry, as numbers and usually as
/// names too. ZIP records the numbers when the archive was written on Unix. 7z
/// records neither, so its entries belong to the extracting user.
///
/// Only Unix can change a file's owner, and only a root process can give one to
/// another user. Anything refused, including every entry on Windows, is still
/// extracted, owned by the extracting user, and counted in
/// [`ExtractSummary::owners_not_restored`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ownership {
    /// Leave every file owned by the extracting user. The default, and what
    /// `tar` does for anyone but root.
    #[default]
    Ignore,

    /// Give each file the user and group numbers the archive recorded, as
    /// `tar --numeric-owner` does.
    ///
    /// Numbers name different people on different machines, so this fits
    /// restoring onto the system the archive came from.
    Ids,

    /// Look up the user and group names the archive recorded, and give each
    /// file the numbers they have on this system, as `tar` does when run as
    /// root.
    ///
    /// A name that is not recorded, or that this system does not know, falls
    /// back to the recorded number. Names are looked up in `/etc/passwd` and
    /// `/etc/group`, so accounts that live only in a directory service such as
    /// LDAP are not found and fall back the same way.
    Names,
}

/// The settings that control an extraction.
///
/// [`crate::Archive`] sets these one at a time; build this directly to set them
/// together.
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    /// How strictly entry names are judged.
    pub name_policy: NamePolicy,

    /// What to do when an extracted file is already there.
    pub overwrite: Overwrite,

    /// Restore the permissions the archive recorded. On by default.
    ///
    /// On Unix that means the mode bits; on Windows, the read-only attribute.
    /// Directories are done last, once everything inside them is written, so
    /// a directory recorded read-only can still be filled. Symbolic links
    /// keep the permissions the system gives them.
    ///
    /// The setuid and setgid bits lend a program its owner's rights, so they
    /// are restored only together with the owner they were recorded for:
    /// setuid when [`ExtractOptions::ownership`] gave the file its recorded
    /// user, setgid when it gave it its recorded group. Otherwise they are
    /// dropped, as `tar` does for anyone but root.
    ///
    /// When this is off, extracted files get the system's default permissions.
    pub preserve_permissions: bool,

    /// Restore the modified and last-accessed times the archive recorded. On
    /// by default.
    ///
    /// Directories are done last, so writing their contents cannot change
    /// their times afterwards. Symbolic links are left alone, since setting a
    /// time through one would change its target.
    ///
    /// When this is off, extracted files carry the time they were written.
    pub preserve_timestamps: bool,

    /// Whose files the extracted ones become. See [`Ownership`].
    pub ownership: Ownership,

    /// Recreate symbolic links. When false, they are skipped instead.
    ///
    /// Either way, a link can never point outside the destination.
    pub restore_symlinks: bool,

    /// How many worker threads to use. `None` uses every core, `Some(1)` one.
    pub threads: Option<usize>,

    /// What to do about an entry that would write outside the destination.
    pub unsafe_entries: UnsafeEntries,

    /// Drop this many leading directories from every name.
    ///
    /// An archive of `myfolder/...` normally extracts into `dest/myfolder/...`.
    /// With `1` it extracts into `dest/...`. An entry left with nothing is
    /// skipped and counted in [`ExtractSummary::skipped`].
    ///
    /// Names are checked for safety first, so stripping can never turn a safe
    /// name into an escaping one.
    pub strip_components: usize,

    /// Drop the leading directory, but only if every entry shares it.
    ///
    /// Does nothing when they do not. Adds to
    /// [`ExtractOptions::strip_components`] rather than replacing it.
    pub strip_root: bool,

    /// Extract only these entries. Empty, the default, means all of them.
    ///
    /// Naming a directory takes everything inside it. Names that match nothing
    /// are ignored rather than reported.
    pub selection: Vec<String>,

    /// The password for an encrypted archive.
    ///
    /// Without it, encrypted entries fail with
    /// [`crate::Error::PasswordRequired`].
    pub password: Option<Password>,

    /// Stop the extraction when this turns true.
    ///
    /// Checked before each entry and while copying one, so a long extraction
    /// stops within one buffer. What was already written stays on disk, and the
    /// call returns [`crate::Error::Cancelled`].
    pub cancel: Option<Arc<AtomicBool>>,

    /// The most memory, in bytes, the archive may make a reader set aside for
    /// one piece of work. 1 GiB by default; `None` removes the limit.
    ///
    /// An archive dictates the size of a decoder's dictionary or model, of the
    /// decoded header of a 7z, and of the map of a sparse file, so a few
    /// crafted bytes can ask for gigabytes. A request over the limit
    /// fails with [`crate::Error::MemoryLimit`] before anything is set aside.
    ///
    /// The limit is per decoder and per header, not a total: entries decoded
    /// on several threads at once are each allowed it. It also governs
    /// listing with [`crate::Archive::entries`].
    pub memory_limit: Option<u64>,
}

impl Default for ExtractOptions {
    fn default() -> Self { ExtractOptions { name_policy: NamePolicy::default(), overwrite: Overwrite::default(), preserve_permissions: true, preserve_timestamps: true, ownership: Ownership::default(), restore_symlinks: true, threads: None, unsafe_entries: UnsafeEntries::default(), strip_components: 0, strip_root: false, selection: Vec::new(), password: None, cancel: None, memory_limit: Some(MemoryLimit::DEFAULT_BYTES) } }
}

impl ExtractOptions {
    pub(crate) fn memory(&self) -> MemoryLimit { MemoryLimit::new(self.memory_limit) }
}

/// The settings that control archive creation.
///
/// [`crate::Archive`] sets these one at a time; build this directly to set them
/// together.
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// The compression effort.
    pub level: Level,

    /// Which method to compress each entry with.
    ///
    /// `None` means deflate for a ZIP and LZMA2 for a 7z, or stored at
    /// [`Level::None`]. A method [`crate::codecs::Method::can_encode`] rejects
    /// fails with [`crate::Error::Unsupported`].
    pub method: Option<crate::codecs::Method>,

    /// Store symbolic links as links rather than copying their targets.
    pub store_symlinks: bool,

    /// Descend into directories instead of storing only what was named.
    pub recursive: bool,

    /// How many worker threads to use. `None` uses every core.
    ///
    /// A tarball is compressed in pieces, one per worker at a time, and the
    /// pieces are the same whatever the number of threads, so the archive
    /// does not depend on it. Each worker holds its piece and its
    /// compressor's tables: up to about 128 MiB per thread, and 2 GiB in
    /// all. A raw `.tar.lzma` cannot be cut into pieces. There the threads,
    /// up to five of them, share the search for matches, which takes the
    /// time down to a little under half; at [`Level::Fast`] it uses one.
    ///
    /// A 7z packed with LZMA2 is cut into pieces in the same way, within its
    /// solid blocks of 64 MiB and within one large file alike, to the same
    /// limits; with another method it is a solid block to a worker. A ZIP
    /// is an entry, or a piece of a large one, to a worker.
    pub threads: Option<usize>,

    /// A comment to store in the archive. ZIP only.
    pub comment: Vec<u8>,

    /// Store long runs of zeros as holes instead of as bytes.
    ///
    /// Tar only, and only for files big enough to gain from it. Finding the
    /// holes means reading every byte, so it is off by default. ZIP and 7z
    /// cannot record a hole and refuse it.
    pub sparse: bool,

    /// Split the output into volumes of at most this many bytes.
    ///
    /// `None` writes one file. See
    /// [`Archive::set_volume_size`](crate::Archive::set_volume_size) for how
    /// each format names and sizes its pieces.
    pub volume_size: Option<u64>,

    /// Encrypt with this password. `None` writes a plain archive.
    pub password: Option<Password>,

    /// Which encryption scheme to use when `password` is set.
    pub encryption: Encryption,

    /// Stop the creation when this turns true.
    ///
    /// Checked before each entry, on every read of a file being stored, and
    /// by the threads that compress, each within a couple of megabytes of
    /// its work, so a long creation stops in well under a second. The call
    /// returns [`crate::Error::Cancelled`] and what it had written of the
    /// archive is removed.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for CreateOptions {
    fn default() -> Self { CreateOptions { level: Level::default(), method: None, store_symlinks: true, recursive: true, threads: None, comment: Vec::new(), sparse: false, volume_size: None, password: None, encryption: Encryption::default(), cancel: None } }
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
    ///
    /// Creating them is not supported, and an empty file in their place would
    /// misrepresent the archive.
    pub specials: u64,

    /// Entries skipped, either because the file was already there under
    /// [`Overwrite::Never`] or because
    /// [`ExtractOptions::strip_components`] left them with no name.
    pub skipped: u64,

    /// Entries passed over as unsafe under [`UnsafeEntries::Skip`].
    pub refused: u64,

    /// Files deleted because the archive marked them removed. 7z only.
    ///
    /// An incremental 7z records a deletion as an anti item: an entry that
    /// names a path and carries nothing. Extracting one removes that path
    /// instead of writing it. Only paths that existed are counted.
    pub deleted: u64,

    /// Entries whose recorded owner could not be given back.
    ///
    /// Always zero under [`Ownership::Ignore`]. Otherwise it counts every entry
    /// the system refused to hand over, which is all of them for anyone but
    /// root and everything on Windows. Entries that recorded no owner are not
    /// counted.
    pub owners_not_restored: u64,

    /// Uncompressed bytes written.
    pub bytes: u64,

    /// Every file the extraction read, in order.
    ///
    /// One path for an ordinary archive. A split set lists every piece that was
    /// opened. [`crate::Archive::volumes`] reports the same list before
    /// extracting.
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

    /// Files stored as a link to an earlier entry rather than as a second copy.
    ///
    /// Always zero on Windows, where no inode is exposed to match them by.
    pub hardlinks: u64,

    /// Device nodes, fifos and sockets left out.
    ///
    /// No format here can store them, so they are counted rather than silently
    /// dropped.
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

    /// The stopper of a creation.
    pub(crate) fn of(options: &CreateOptions) -> Self { Stopper { flag: options.cancel.clone() } }

    /// The flag itself, for code that cannot borrow the stopper: a
    /// compressor's own threads, or a codec that knows nothing of this
    /// module.
    pub(crate) fn flag(&self) -> Option<Arc<AtomicBool>> { self.flag.clone() }

    /// A stopper nobody can trip, for callers that offer no way to cancel.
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

/// A reader or writer that stops with [`Error::Cancelled`] once asked to.
///
/// Decoding and copying one entry is a loop of reads and writes, so putting
/// this around either end of it makes a long entry stop within one buffer.
///
/// [`Error::Cancelled`]: crate::utils::error::Error::Cancelled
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

pub(crate) fn thread_count(requested: Option<usize>, work_items: usize) -> usize {
    let available = std::thread::available_parallelism().map_or(1, |n| n.get());
    let want = requested.unwrap_or(available).max(1);
    want.min(available.max(1)).min(work_items.max(1))
}
