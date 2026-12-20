use std::fs;
use std::path::Path;

use crate::platform::{EntryKind, EntryMeta};
use crate::utils::error::{Error, Result, Unsupported};

pub const HOST_SYSTEM: u8 = 0;

pub fn describe(md: &fs::Metadata) -> Result<EntryMeta> {
    let kind = if md.is_dir() { EntryKind::Directory } else { EntryKind::File };
    Ok(EntryMeta { kind, ..EntryMeta::file() })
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

pub fn read_symlink_target(_path: &Path) -> Result<Vec<u8>> { Err(Error::Unsupported(Unsupported::Other("symlinks on this platform"))) }

pub fn create_symlink_to(target: &str, path: &Path, _directory: Option<bool>) -> Result<()> { create_symlink(target, path) }

pub fn create_symlink(_target: &str, _path: &Path) -> Result<()> { Err(Error::Unsupported(Unsupported::Other("symlinks on this platform"))) }

pub fn apply_permissions(_path: &Path, _meta: &EntryMeta) -> Result<()> { Ok(()) }

pub fn apply_permissions_without(_path: &Path, _meta: &EntryMeta, _withheld: u32) -> Result<()> { Ok(()) }

pub fn apply_owner(_path: &Path, _meta: &EntryMeta, uid: Option<u32>, gid: Option<u32>) -> Result<bool> { Ok(uid.is_none() && gid.is_none()) }

pub fn apply_times(path: &Path, meta: &EntryMeta) -> Result<()> {
    if meta.kind == EntryKind::Symlink {
        return Ok(());
    }
    let Some(times) = crate::platform::file_times(meta) else { return Ok(()) };

    match fs::File::open(path)?.set_times(times) {
        Err(e) if crate::platform::times_not_representable(&e) => Ok(()),
        other => Ok(other?),
    }
}
