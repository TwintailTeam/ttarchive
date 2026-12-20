use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::pipeline::{ExtractOptions, Overwrite, UnsafeEntries};
use crate::platform::{EntryKind, policy};
use crate::utils::error::{Error, PathRejection, Result};

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Rejected {
    pub(crate) refused: u64,
    pub(crate) stripped: u64,
    pub(crate) collided: u64,
}

impl Rejected {
    pub(crate) fn skipped(&self) -> u64 { self.stripped + self.collided }
}

pub(crate) fn selected(name: &str, selection: &[String]) -> bool {
    if selection.is_empty() {
        return true;
    }
    let name = name.trim_end_matches('/');
    selection.iter().any(|want| {
        let want = want.trim_end_matches('/');
        name == want || (name.len() > want.len() && name.starts_with(want) && name.as_bytes()[want.len()] == b'/')
    })
}

pub(crate) fn strip_depth<'a>(names: impl Iterator<Item = &'a str>, options: &ExtractOptions) -> usize { options.strip_components + usize::from(options.strip_root && has_common_root(names)) }

pub(crate) fn has_common_root<'a>(names: impl Iterator<Item = &'a str>) -> bool {
    let mut root: Option<&str> = None;
    let mut nested = false;

    for name in names {
        let mut parts = policy::components(name);
        let Some(first) = parts.next() else { return false };
        if parts.next().is_some() {
            nested = true;
        }

        match root {
            None => root = Some(first),
            Some(seen) if seen == first => {}
            Some(_) => return false,
        }
    }

    nested
}

pub(crate) fn strip_leading(path: &Path, count: usize) -> PathBuf {
    if count == 0 {
        return path.to_path_buf();
    }
    path.components().skip(count).collect()
}

pub(crate) fn place(name: &str, strip: usize, options: &ExtractOptions, rejected: &mut Rejected) -> Result<Option<PathBuf>> {
    // "./" names the destination itself, which is how bsdtar and others
    // record the directory an archive was made from. There is nothing to
    // create and nothing unsafe about it.
    if !name.is_empty() && policy::components(name).next().is_none() {
        return Ok(None);
    }

    let relative = match policy::to_relative_path(name, options.name_policy) {
        Ok(path) => path,
        Err(reason) => {
            if options.unsafe_entries == UnsafeEntries::Skip {
                rejected.refused += 1;
                return Ok(None);
            }
            return Err(Error::UnsafeEntryPath { name: name.to_owned(), reason });
        }
    };

    let relative = strip_leading(&relative, strip);
    if relative.as_os_str().is_empty() {
        rejected.stripped += 1;
        return Ok(None);
    }

    Ok(Some(relative))
}

pub(crate) struct Claims {
    seen: HashMap<PathBuf, usize>,
    folds_case: bool,
}

pub(crate) enum Claim {
    Fresh,
    Replaces(usize),
    Drop,
}

impl Claims {
    pub(crate) fn new() -> Self { Claims { seen: HashMap::new(), folds_case: false } }

    /// Claims for an extraction into `dest`.
    ///
    /// Where the destination's file system ignores case, `Readme` and
    /// `README` are one file, and two workers writing them at once would
    /// interleave their bytes. Such names are treated as the same path here,
    /// so the later entry replaces the earlier or is dropped, as two entries
    /// with identical names are.
    pub(crate) fn for_destination(dest: &Path) -> Self { Claims { seen: HashMap::new(), folds_case: folds_case(dest) } }

    fn key(&self, path: &Path) -> PathBuf { if self.folds_case { PathBuf::from(path.to_string_lossy().to_lowercase()) } else { path.to_path_buf() } }

    pub(crate) fn claim(&mut self, path: &Path, slot: usize, kind: EntryKind, overwrite: Overwrite, rejected: &mut Rejected) -> Result<Claim> {
        if kind == EntryKind::Directory {
            return Ok(Claim::Fresh);
        }

        let key = self.key(path);
        if let Some(&earlier) = self.seen.get(&key) {
            rejected.collided += 1;
            return match overwrite {
                Overwrite::Always => Ok(Claim::Replaces(earlier)),
                Overwrite::Never => Ok(Claim::Drop),
                Overwrite::Error => Err(Error::Io(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{} appears twice after stripping", path.display())))),
            };
        }

        self.seen.insert(key, slot);
        Ok(Claim::Fresh)
    }
}

impl Default for Claims {
    fn default() -> Self { Self::new() }
}

/// Whether the file system `dest` is, or will be made, on ignores case.
///
/// Only writing a name and looking for it in the other case tells: the
/// directory's own name lives on its parent's file system, which need not
/// be the same one. The probe goes into the deepest part of `dest` that
/// exists and is removed at once; where it cannot be written, nothing can
/// be extracted there either, and the answer does not matter.
fn folds_case(dest: &Path) -> bool {
    let absolute = std::path::absolute(dest).unwrap_or_else(|_| dest.to_path_buf());
    let Some(existing) = absolute.ancestors().find(|ancestor| ancestor.is_dir()) else { return false };

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let name = format!(".ttarchive-probe-{}-{stamp}", std::process::id());
    let probe = existing.join(&name);

    if fs::OpenOptions::new().write(true).create_new(true).open(&probe).is_err() {
        return false;
    }
    let folds = fs::symlink_metadata(existing.join(name.to_uppercase())).is_ok();
    let _ = fs::remove_file(&probe);
    folds
}

pub(crate) fn check_destination(dest: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(dest)
        && md.is_symlink()
    {
        return Err(Error::UnsafeEntryPath { name: dest.display().to_string(), reason: PathRejection::SymlinkEscape });
    }
    Ok(())
}

/// Make `relative` a directory under `root`, creating what is missing.
///
/// A file standing where a directory is needed is replaced only under
/// [`Overwrite::Always`]. The other two policies promise to leave existing
/// files alone, so there the conflict is an error: nothing below that path
/// could be extracted without deleting the file first.
pub(crate) fn create_directory(root: &Path, relative: &Path, overwrite: Overwrite) -> Result<()> {
    let mut current = root.to_path_buf();

    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(Error::UnsafeEntryPath { name: relative.display().to_string(), reason: PathRejection::ParentTraversal });
        };
        current.push(name);

        match fs::symlink_metadata(&current) {
            Ok(md) if md.is_dir() => {}
            Ok(md) if md.is_symlink() => {
                return Err(Error::UnsafeEntryPath { name: current.display().to_string(), reason: PathRejection::SymlinkEscape });
            }
            Ok(_) if overwrite == Overwrite::Always => {
                crate::utils::io::named(fs::remove_file(&current), &current)?;
                crate::utils::io::named(fs::create_dir(&current), &current)?;
            }
            Ok(_) => {
                return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{} already exists and is not a directory", current.display()))));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::utils::io::named(fs::create_dir(&current), &current)?;
            }
            Err(e) => return Err(Error::from(e)),
        }
    }

    Ok(())
}

/// [`create_directory`] for an entry of an archive, under the caller's
/// policy for unsafe entries. Returns whether there is now a directory for
/// the entry to go in.
///
/// A link standing in the destination where the entry needs a directory is
/// the one thing that can be in the way without being an error of the file
/// system: the entry's own name is harmless, and it is the place it would
/// land in that is not. Under [`UnsafeEntries::Skip`] that is an entry to
/// pass over like any other unsafe one, not a reason to stop.
pub(crate) fn make_room(root: &Path, relative: &Path, options: &ExtractOptions) -> Result<bool> {
    match create_directory(root, relative, options.overwrite) {
        Ok(()) => Ok(true),
        Err(Error::UnsafeEntryPath { .. }) if options.unsafe_entries == UnsafeEntries::Skip => Ok(false),
        Err(e) => Err(e),
    }
}

/// [`make_room`] for the directory an entry at `relative` is to be put in.
pub(crate) fn make_room_for(root: &Path, relative: &Path, options: &ExtractOptions) -> Result<bool> {
    match relative.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        Some(parent) => make_room(root, parent, options),
        None => Ok(true),
    }
}

pub(crate) fn should_write(path: &Path, overwrite: Overwrite) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(Error::from(e)),
        Ok(_) => match overwrite {
            Overwrite::Always => {
                let _ = fs::remove_file(path);
                Ok(true)
            }
            Overwrite::Never => Ok(false),
            Overwrite::Error => Err(Error::Io(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{} already exists", path.display())))),
        },
    }
}
