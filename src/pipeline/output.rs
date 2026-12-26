use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::utils::error::Result;

pub(crate) struct Landing {
    target: PathBuf,
    written: PathBuf,
    discard: bool,
    settled: bool,
}

const TEMPORARY_NAMES: u32 = 64;

impl Landing {
    pub(crate) fn open(target: &Path) -> Result<(File, Landing)> {
        let is_link = fs::symlink_metadata(target).is_ok_and(|found| found.file_type().is_symlink());
        let place = if is_link { fs::canonicalize(target).ok() } else { Some(target.to_path_buf()) };
        let standing = fs::metadata(target).ok();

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
                        if let Some(found) = &standing {
                            let _ = fs::set_permissions(&temporary, found.permissions());
                        }
                        return Ok((file, Landing { target: place, written: temporary, discard: true, settled: false }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(_) => break,
                }
            }
        }

        let file = crate::utils::io::create(target)?;
        Ok((file, Landing { target: target.to_path_buf(), written: target.to_path_buf(), discard: true, settled: false }))
    }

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

pub(crate) struct Own {
    identity: Option<(u64, u64)>,
    path: Option<PathBuf>,
}

impl Own {
    pub(crate) fn of(archive: &Path) -> Self {
        let found = fs::metadata(archive).ok().filter(|found| found.is_file());
        Own { identity: found.as_ref().and_then(number), path: found.and_then(|_| fs::canonicalize(archive).ok()) }
    }

    pub(crate) fn is(&self, path: &Path, found: &fs::Metadata) -> bool {
        let Some(own) = &self.path else { return false };

        match (self.identity, number(found)) {
            (Some(mine), Some(theirs)) => mine == theirs,
            _ => path.file_name() == own.file_name() && fs::canonicalize(path).is_ok_and(|resolved| &resolved == own),
        }
    }
}

#[cfg(unix)]
fn number(found: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((found.dev(), found.ino()))
}

#[cfg(not(unix))]
fn number(_found: &fs::Metadata) -> Option<(u64, u64)> { None }
