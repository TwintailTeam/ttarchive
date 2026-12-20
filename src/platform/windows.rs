use std::fs;
use std::io;
use std::os::windows::fs::{MetadataExt, symlink_dir, symlink_file};
use std::path::Path;

use crate::platform::{EntryKind, EntryMeta, dos, mode};
use crate::utils::error::Result;

pub const HOST_SYSTEM: u8 = 10;

const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

fn unix_time(ticks: u64) -> Option<i64> {
    if ticks == 0 {
        return None;
    }
    Some(crate::utils::datetime::unix_from_filetime(ticks))
}

fn below_a_second(ticks: u64) -> u32 { crate::utils::datetime::nanos_of_filetime(ticks) }

pub fn describe(md: &fs::Metadata) -> Result<EntryMeta> {
    let attrs = md.file_attributes();

    let kind = if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && md.is_symlink() {
        EntryKind::Symlink
    } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        EntryKind::Directory
    } else {
        EntryKind::File
    };

    let mut dos_attrs = 0u8;
    if attrs & FILE_ATTRIBUTE_READONLY != 0 {
        dos_attrs |= dos::READONLY;
    }
    if attrs & FILE_ATTRIBUTE_HIDDEN != 0 {
        dos_attrs |= dos::HIDDEN;
    }
    if attrs & FILE_ATTRIBUTE_SYSTEM != 0 {
        dos_attrs |= dos::SYSTEM;
    }
    if attrs & FILE_ATTRIBUTE_ARCHIVE != 0 {
        dos_attrs |= dos::ARCHIVE;
    }
    if kind == EntryKind::Directory {
        dos_attrs |= dos::DIRECTORY;
    }

    let readonly = attrs & FILE_ATTRIBUTE_READONLY != 0;
    let unix_mode = match kind {
        EntryKind::Directory => mode::S_IFDIR | mode::DEFAULT_DIR,
        EntryKind::Symlink => mode::S_IFLNK | 0o777,
        EntryKind::File => mode::S_IFREG | if readonly { 0o444 } else { mode::DEFAULT_FILE },
    };

    Ok(EntryMeta { kind, unix_mode: Some(unix_mode), dos_attrs: Some(dos_attrs), mtime: unix_time(md.last_write_time()), atime: unix_time(md.last_access_time()), ctime: unix_time(md.creation_time()), mtime_nanos: below_a_second(md.last_write_time()), atime_nanos: below_a_second(md.last_access_time()), ctime_nanos: below_a_second(md.creation_time()), uid: None, gid: None, user: None, group: None })
}

pub fn identity(_md: &fs::Metadata) -> Option<(u64, u64)> { None }

pub fn create_hard_link(target: &Path, path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    fs::hard_link(target, path)?;
    Ok(())
}

pub fn read_symlink_target(path: &Path) -> Result<Vec<u8>> {
    let target = fs::read_link(path)?;
    let s = target.to_str().ok_or_else(|| crate::utils::error::Error::malformed(format!("symlink target of {} is not valid UTF-8", path.display())))?;
    Ok(s.replace('\\', "/").into_bytes())
}

/// Make a link at `path` pointing at `target`, as a link to a directory or
/// to a file by what stands at `target` now.
///
/// That is right for a link made on its own. A link made while an archive
/// is extracted may point at a directory that is not there yet; see
/// [`create_symlink_to`].
pub fn create_symlink(target: &str, path: &Path) -> Result<()> { create_symlink_to(target, path, None) }

/// [`create_symlink`], for a caller that knows whether the link is to a
/// directory.
///
/// Windows has a kind of link for each, and one made as the wrong kind
/// does not resolve. `directory` is what the caller knows of the target,
/// from the archive the link came out of; only where it knows nothing is
/// the disk asked, which can say no more than what is there so far.
pub fn create_symlink_to(target: &str, path: &Path, directory: Option<bool>) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let native = target.replace('/', "\\");

    let target_is_dir = crate::platform::policy::directory_link(directory, path.parent().map(|p| p.join(&native)).is_some_and(|p| p.is_dir()));

    let result = if target_is_dir { symlink_dir(&native, path) } else { symlink_file(&native, path) };

    result.map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "creating symlink {} requires Developer Mode or \
                     SeCreateSymbolicLinkPrivilege",
                    path.display()
                ),
            )
            .into()
        } else {
            crate::utils::error::Error::Io(e)
        }
    })
}

pub fn apply_permissions_without(path: &Path, meta: &EntryMeta, _withheld: u32) -> Result<()> { apply_permissions(path, meta) }

pub fn apply_permissions(path: &Path, meta: &EntryMeta) -> Result<()> {
    if meta.kind == EntryKind::Symlink {
        return Ok(());
    }
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(meta.is_readonly());
    fs::set_permissions(path, perms)?;
    Ok(())
}

pub fn apply_owner(_path: &Path, _meta: &EntryMeta, uid: Option<u32>, gid: Option<u32>) -> Result<bool> { Ok(uid.is_none() && gid.is_none()) }

const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;

const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

pub fn apply_times(path: &Path, meta: &EntryMeta) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;

    if meta.kind == EntryKind::Symlink {
        return Ok(());
    }
    let Some(times) = crate::platform::file_times(meta) else { return Ok(()) };

    let handle = fs::OpenOptions::new().access_mode(FILE_WRITE_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)?;
    match handle.set_times(times) {
        Err(e) if crate::platform::times_not_representable(&e) => Ok(()),
        other => Ok(other?),
    }
}
