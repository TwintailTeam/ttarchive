use std::path::{Component, Path, PathBuf};

use crate::utils::error::PathRejection;

/// How strictly entry names are judged before extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NamePolicy {
    /// Refuse on every platform what Windows refuses.
    ///
    /// Covers reserved device names such as `CON`, the characters `:` and `?`,
    /// and names ending in a space or a dot.
    Strict,

    /// Refuse only what the running platform refuses. The default.
    #[default]
    Native,
}

const WINDOWS_RESERVED: [&str; 24] = ["CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"];

const WINDOWS_ILLEGAL: [char; 7] = ['<', '>', ':', '"', '|', '?', '*'];

const ON_WINDOWS: bool = cfg!(windows);

pub fn components(name: &str) -> impl Iterator<Item = &str> { name.split(['/', '\\']).filter(|c| !c.is_empty() && *c != ".") }

fn is_rooted(name: &str) -> bool { matches!(name.as_bytes().first(), Some(b'/') | Some(b'\\')) }

fn has_drive_prefix(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()
}

fn check_windows_component(component: &str) -> Result<(), PathRejection> {
    if component.contains(WINDOWS_ILLEGAL) {
        return Err(PathRejection::IllegalCharacter);
    }

    if component.ends_with('.') || component.ends_with(' ') {
        return Err(PathRejection::IllegalCharacter);
    }

    let stem = component.split('.').next().unwrap_or(component);
    if WINDOWS_RESERVED.iter().any(|r| stem.eq_ignore_ascii_case(r)) {
        return Err(PathRejection::IllegalCharacter);
    }

    Ok(())
}

pub fn validate(name: &str, policy: NamePolicy) -> Result<(), PathRejection> {
    if name.is_empty() {
        return Err(PathRejection::Empty);
    }

    if name.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err(PathRejection::IllegalCharacter);
    }

    if is_rooted(name) {
        return Err(PathRejection::Absolute);
    }

    if (policy == NamePolicy::Strict || ON_WINDOWS) && has_drive_prefix(name) {
        return Err(PathRejection::Absolute);
    }

    let mut any = false;
    for component in components(name) {
        if component == ".." {
            return Err(PathRejection::ParentTraversal);
        }
        any = true;

        if policy == NamePolicy::Strict || ON_WINDOWS {
            check_windows_component(component)?;
        }
    }

    if !any {
        return Err(PathRejection::Empty);
    }

    Ok(())
}

pub fn to_relative_path(name: &str, policy: NamePolicy) -> Result<PathBuf, PathRejection> {
    validate(name, policy)?;
    Ok(components(name).collect())
}

pub fn has_directory_suffix(name: &str) -> bool { name.ends_with('/') || name.ends_with('\\') }

pub fn to_entry_name(path: &Path, is_dir: bool) -> Option<String> {
    let mut name = String::with_capacity(path.as_os_str().len() + 1);

    for c in path.components() {
        match c {
            Component::Normal(s) => {
                if !name.is_empty() {
                    name.push('/');
                }
                name.push_str(s.to_str()?);
            }
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return None,
        }
    }

    if name.is_empty() {
        return None;
    }
    if is_dir {
        name.push('/');
    }
    Some(name)
}

/// The paths an extraction is about to turn into symbolic links.
pub type PlannedLinks = std::collections::HashSet<std::path::PathBuf>;

/// Whether a link at `link_path` pointing at `target` could resolve outside
/// `root`.
///
/// Counting `..` against the link's depth is not enough on its own: with
/// `x/l -> ..` in place, `m -> x/l/..` counts as staying inside while it
/// resolves to the parent of `root`. So a target is also refused when it
/// passes through anything that is a link, whether one this extraction has
/// planned or one already on disk.
pub fn symlink_target_escapes(root: &Path, link_path: &Path, target: &str, planned: &PlannedLinks) -> bool {
    if is_rooted(target) || has_drive_prefix(target) {
        return true;
    }

    let Some(parent) = link_path.parent() else {
        return true;
    };

    let Ok(rel) = parent.strip_prefix(root) else {
        return true;
    };
    let mut depth = rel.components().filter(|c| matches!(c, Component::Normal(_))).count() as i64;

    let mut at = parent.to_path_buf();
    let mut components = target.split(['/', '\\']).filter(|component| !matches!(*component, "" | ".")).peekable();

    while let Some(component) = components.next() {
        if component == ".." {
            depth -= 1;
            if depth < 0 {
                return true;
            }
            at.pop();
            continue;
        }

        depth += 1;
        at.push(component);
        if components.peek().is_some() && is_link(&at, planned) {
            return true;
        }
    }

    false
}

/// Whether `relative`, joined to `root`, passes through a symbolic link
/// before its last component.
pub fn crosses_link(root: &Path, relative: &Path) -> bool {
    let mut at = root.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        at.push(component);
        if components.peek().is_some() && is_link(&at, &PlannedLinks::new()) {
            return true;
        }
    }
    false
}

fn is_link(path: &Path, planned: &PlannedLinks) -> bool { planned.contains(path) || std::fs::symlink_metadata(path).is_ok_and(|md| md.file_type().is_symlink()) }

/// What an archive holds at each of its paths, for telling what a link in
/// it leads to before either is on disk.
///
/// Windows has two kinds of symbolic link, to a file and to a directory,
/// and one made as the wrong kind does not work. Looking at what stands
/// where the link points is no answer while an archive is being extracted:
/// the directory may be an entry further on. The archive itself knows, and
/// this is what it knows.
#[derive(Debug, Default)]
pub struct Shapes {
    held: std::collections::HashMap<PathBuf, Shape>,
    idle: bool,
}

#[derive(Debug)]
enum Shape {
    Directory,
    File,
    Link(String),
}

/// How many links a link may lead through before the answer is given up.
const LINK_HOPS: usize = 16;

impl Shapes {
    pub fn new() -> Self { Self::default() }

    /// Shapes that are kept only where the answer is needed: on Windows.
    /// Elsewhere nothing is recorded and nothing is known.
    pub fn where_links_have_kinds() -> Self { Shapes { held: std::collections::HashMap::new(), idle: !cfg!(windows) } }

    /// The archive has a directory at `relative`.
    pub fn directory(&mut self, relative: &Path) { self.put(relative, Shape::Directory) }

    /// The archive has a file at `relative`.
    pub fn file(&mut self, relative: &Path) { self.put(relative, Shape::File) }

    /// The archive has a link at `relative`, pointing at `target`.
    pub fn link(&mut self, relative: &Path, target: &str) { self.put(relative, Shape::Link(target.to_owned())) }

    fn put(&mut self, relative: &Path, shape: Shape) {
        if self.idle {
            return;
        }

        // Whatever lies above an entry is a directory, stored or not.
        let mut above = relative.parent();
        while let Some(directory) = above.filter(|directory| !directory.as_os_str().is_empty()) {
            if self.held.contains_key(directory) {
                break;
            }
            self.held.insert(directory.to_path_buf(), Shape::Directory);
            above = directory.parent();
        }

        self.held.insert(relative.to_path_buf(), shape);
    }

    /// Whether the link the archive stores at `link`, pointing at `target`,
    /// leads to a directory: `Some` where the archive holds what it points
    /// at, through however many of its own links, and `None` where it
    /// points outside the archive or at nothing in it.
    pub fn leads_to_directory(&self, link: &Path, target: &str) -> Option<bool> {
        let mut at = self.follow(link, target)?;

        for _ in 0..LINK_HOPS {
            // The archive's own top is a directory, and is never an entry.
            if at.as_os_str().is_empty() {
                return Some(true);
            }
            match self.held.get(&at)? {
                Shape::Directory => return Some(true),
                Shape::File => return Some(false),
                Shape::Link(onward) => at = self.follow(&at, onward)?,
            }
        }
        None
    }

    /// What the archive knows of the link it stores at `link`, pointing at
    /// `target` and described by `meta`: whether it is a link to a
    /// directory, or nothing.
    ///
    /// What the archive holds where the link points comes first. Failing
    /// that, what the link's own entry records: Windows archivers mark a
    /// link to a directory with the directory attribute.
    pub fn knows(&self, link: &Path, target: &str, meta: &crate::platform::EntryMeta) -> Option<bool> { self.leads_to_directory(link, target).or_else(|| recorded_as_directory(meta)) }

    /// Where `target` leads from the directory `link` is in, as a path
    /// within the archive, or `None` if it leads out of it.
    fn follow(&self, link: &Path, target: &str) -> Option<PathBuf> {
        if is_rooted(target) || has_drive_prefix(target) {
            return None;
        }

        let mut at: Vec<&std::ffi::OsStr> = link.parent()?.components().map(|component| component.as_os_str()).collect();
        for component in target.split(['/', '\\']).filter(|component| !matches!(*component, "" | ".")) {
            if component == ".." {
                at.pop()?;
            } else {
                at.push(std::ffi::OsStr::new(component));
            }
        }

        Some(at.into_iter().collect())
    }
}

/// What a link's entry records about what it points at: `Some(true)` where
/// it carries the DOS directory attribute, and nothing otherwise, since an
/// archiver that does not set the attribute for directories says nothing by
/// leaving it off.
pub fn recorded_as_directory(meta: &crate::platform::EntryMeta) -> Option<bool> { meta.dos_attrs.filter(|attributes| attributes & crate::platform::dos::DIRECTORY != 0).map(|_| true) }

/// Whether a link is to be made as a link to a directory, on a system
/// where that has to be said.
///
/// What the archive `knows` settles it: see [`Shapes::knows`]. Where it
/// knows nothing, as of a link that points outside the archive, all there
/// is to go by is whether a directory stands there on disk.
pub fn directory_link(knows: Option<bool>, on_disk: bool) -> bool { knows.unwrap_or(on_disk) }
