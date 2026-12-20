//! Where an archive that is being made is written, and what becomes of it
//! if the making fails.
//!
//! An archive is whole or it is of no use, so one that is not finished is
//! taken away again, and one that already stood at the path is not touched
//! until there is a whole one to put in its place: the new archive is
//! written under a temporary name beside it and renamed once it is done,
//! as zip and 7-Zip do.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::utils::error::Result;

/// The file an archive is being written to, to be put in its place with
/// [`Landing::settle`] or, if that is never reached, removed.
pub(crate) struct Landing {
    /// Where the archive is to end up.
    target: PathBuf,
    /// Where it is being written: a temporary beside the target, or the
    /// target itself where no temporary could be made.
    written: PathBuf,
    /// Whether what was written is this call's to take away again. A
    /// device or a pipe that was written straight to is not.
    discard: bool,
    settled: bool,
}

/// How many temporary names are tried before the archive is written in
/// place. Each carries this process's number, so only a temporary the same
/// process left behind, or one of its own threads holds, can be in the way.
const TEMPORARY_NAMES: u32 = 64;

impl Landing {
    /// Open the file to write an archive for `target` to.
    ///
    /// Nothing at `target` is changed by this. A link there is followed, as
    /// writing to it would have, so the archive replaces the file it names
    /// and the link stays a link.
    pub(crate) fn open(target: &Path) -> Result<(File, Landing)> {
        let is_link = fs::symlink_metadata(target).is_ok_and(|found| found.file_type().is_symlink());
        let place = if is_link { fs::canonicalize(target).ok() } else { Some(target.to_path_buf()) };
        let standing = fs::metadata(target).ok();

        // A device, a pipe, or a link to nothing: there is no putting a
        // file in its place by renaming, and nothing of ours to remove.
        let Some(place) = place.filter(|_| standing.as_ref().is_none_or(|found| found.is_file())) else {
            let file = crate::utils::io::create(target)?;
            return Ok((file, Landing { target: target.to_path_buf(), written: target.to_path_buf(), discard: false, settled: false }));
        };

        if let Some(file_name) = place.file_name() {
            for attempt in 0..TEMPORARY_NAMES {
                let mut name = file_name.to_os_string();
                name.push(format!(".{}-{attempt}.tmp", std::process::id()));
                let temporary = place.with_file_name(name);

                match OpenOptions::new().write(true).create_new(true).open(&temporary) {
                    Ok(file) => {
                        // The archive it replaces may have been kept from
                        // other users; the new one should be too.
                        if let Some(found) = &standing {
                            let _ = fs::set_permissions(&temporary, found.permissions());
                        }
                        return Ok((file, Landing { target: place, written: temporary, discard: true, settled: false }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    // A directory that takes no new files, or a name too
                    // long with the suffix on it: write in place instead.
                    Err(_) => break,
                }
            }
        }

        let file = crate::utils::io::create(target)?;
        Ok((file, Landing { target: target.to_path_buf(), written: target.to_path_buf(), discard: true, settled: false }))
    }

    /// The archive is whole: put it where it belongs. The file has to be
    /// closed by now.
    pub(crate) fn settle(mut self) -> Result<()> {
        if self.written != self.target {
            crate::utils::io::named(fs::rename(&self.written, &self.target), &self.target)?;
        }
        self.settled = true;
        Ok(())
    }
}

impl Drop for Landing {
    fn drop(&mut self) {
        if !self.settled && self.discard {
            let _ = fs::remove_file(&self.written);
        }
    }
}

/// The archive being made, as a walk over the inputs can know it, so as to
/// leave it out of itself.
///
/// Making an archive of the directory it stands in is the ordinary way to
/// meet it: the second time round it is there to be found. tar and zip pass
/// over their own output, and so does this.
pub(crate) struct Own {
    identity: Option<(u64, u64)>,
    path: Option<PathBuf>,
}

impl Own {
    pub(crate) fn of(archive: &Path) -> Self {
        let found = fs::metadata(archive).ok().filter(|found| found.is_file());
        Own { identity: found.as_ref().and_then(number), path: found.and_then(|_| fs::canonicalize(archive).ok()) }
    }

    /// Whether the file at `path`, described by `found`, is the archive.
    pub(crate) fn is(&self, path: &Path, found: &fs::Metadata) -> bool {
        let Some(own) = &self.path else { return false };

        match (self.identity, number(found)) {
            (Some(mine), Some(theirs)) => mine == theirs,
            // Where files carry no number to tell them by, the name has
            // to do, and resolving every path of a large tree would cost
            // more than the walk: only a file of the same name is looked at.
            _ => path.file_name() == own.file_name() && fs::canonicalize(path).is_ok_and(|resolved| &resolved == own),
        }
    }
}

/// The numbers a file is known by whatever it is called, where the system
/// gives files such numbers.
#[cfg(unix)]
fn number(found: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((found.dev(), found.ino()))
}

#[cfg(not(unix))]
fn number(_found: &fs::Metadata) -> Option<(u64, u64)> { None }
