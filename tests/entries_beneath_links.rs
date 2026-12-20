//! An entry whose own name is harmless can still be headed somewhere it
//! must not go: into a directory that, in the destination, is a link to
//! somewhere else. Nothing is ever written through such a link. Whether the
//! entry stops the extraction or is passed over is the caller's choice, as
//! for any other unsafe entry.

#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use ttarchive::{Archive, ArchiveType, Error, ExtractOptions, Overwrite, UnsafeEntries};

/// Entries of the archive that land beneath a link in the destination:
/// `sub/`, `sub/a.txt`, `sub/link`, `sub/nested/`, `sub/nested/b.txt`,
/// `deep/inner/` and `deep/inner/c.txt`.
const BENEATH: u64 = 7;

fn archive(dir: &TempDir, kind: ArchiveType) -> PathBuf {
    let source = dir.join("source");
    if !source.exists() {
        dir.write("source/sub/a.txt", b"beneath a link");
        dir.write("source/sub/nested/b.txt", b"two levels beneath a link");
        std::os::unix::fs::symlink("a.txt", source.join("sub/link")).unwrap();
        dir.write("source/deep/inner/c.txt", b"beneath a link further down");
        dir.write("source/deep/beside.txt", b"beside the link, in a real directory");
        dir.write("source/ok/d.txt", b"nowhere near a link");
        dir.write("source/top.txt", b"at the top");
    }

    let path = dir.join(format!("made{}", kind.extension()));
    Archive::new(&path).set_type(kind).create_from([source.join("sub"), source.join("deep"), source.join("ok"), source.join("top.txt")]).unwrap();
    path
}

/// A destination in which `sub` and `deep/inner` are links to a directory
/// outside it.
fn destination(dir: &TempDir, tag: &str) -> (PathBuf, PathBuf) {
    let outside = dir.join(format!("outside-{tag}"));
    let dest = dir.join(format!("dest-{tag}"));
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(dest.join("deep")).unwrap();
    std::fs::write(outside.join("keep.txt"), b"here before the extraction").unwrap();
    std::os::unix::fs::symlink(&outside, dest.join("sub")).unwrap();
    std::os::unix::fs::symlink(&outside, dest.join("deep/inner")).unwrap();
    (dest, outside)
}

fn untouched(outside: &Path, label: &str) {
    let names: Vec<String> = std::fs::read_dir(outside).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, vec!["keep.txt".to_owned()], "{label}: something was written through a link, to outside the destination");
    assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"here before the extraction", "{label}");
}

/// Each format, and a tarball both as it is planned and as it is read in one
/// pass, which a small memory limit forces.
fn ways() -> Vec<(ArchiveType, Option<u64>, &'static str)> { vec![(ArchiveType::Zip, None, "zip"), (ArchiveType::SevenZ, None, "7z"), (ArchiveType::Tar, None, "tar"), (ArchiveType::TarGz, None, "tar.gz, planned"), (ArchiveType::TarGz, Some(700), "tar.gz, in one pass")] }

#[test]
fn an_entry_beneath_a_link_in_the_destination_stops_the_extraction() {
    let dir = TempDir::new("beneath-refuse");

    for (index, (kind, limit, label)) in ways().into_iter().enumerate() {
        let path = archive(&dir, kind);
        let (dest, outside) = destination(&dir, &index.to_string());

        let mut options = ExtractOptions::default();
        if limit.is_some() {
            options.memory_limit = limit;
        }
        let result = Archive::new(&path).with_extract_options(options).extract_to(&dest);

        assert!(matches!(result, Err(Error::UnsafeEntryPath { .. })), "{label}: expected the entry to be refused, got {result:?}");
        untouched(&outside, label);
        assert!(std::fs::symlink_metadata(dest.join("sub")).unwrap().is_symlink(), "{label}");
    }
}

#[test]
fn an_entry_beneath_a_link_in_the_destination_can_be_passed_over() {
    let dir = TempDir::new("beneath-skip");

    for overwrite in [Overwrite::Always, Overwrite::Never, Overwrite::Error] {
        for (index, (kind, limit, label)) in ways().into_iter().enumerate() {
            let label = format!("{label}, {overwrite:?}");
            let path = archive(&dir, kind);
            let (dest, outside) = destination(&dir, &format!("{overwrite:?}-{index}"));

            let mut options = ExtractOptions { unsafe_entries: UnsafeEntries::Skip, overwrite, ..ExtractOptions::default() };
            if limit.is_some() {
                options.memory_limit = limit;
            }
            let summary = Archive::new(&path).with_extract_options(options).extract_to(&dest).unwrap_or_else(|e| panic!("{label}: {e}"));

            assert_eq!(summary.refused, BENEATH, "{label}: {summary:?}");
            assert_eq!(summary.files, 3, "{label}: {summary:?}");
            assert_eq!(summary.symlinks, 0, "{label}: {summary:?}");
            untouched(&outside, &label);

            assert_eq!(std::fs::read(dest.join("ok/d.txt")).unwrap(), b"nowhere near a link", "{label}");
            assert_eq!(std::fs::read(dest.join("top.txt")).unwrap(), b"at the top", "{label}");
            assert_eq!(std::fs::read(dest.join("deep/beside.txt")).unwrap(), b"beside the link, in a real directory", "{label}");
            assert!(std::fs::symlink_metadata(dest.join("sub")).unwrap().is_symlink(), "{label}: the link was replaced");
            assert!(std::fs::symlink_metadata(dest.join("deep/inner")).unwrap().is_symlink(), "{label}: the link was replaced");
        }
    }
}

#[test]
fn a_directory_entry_does_not_restore_its_mode_or_time_through_a_link() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("beneath-restore");

    for (index, (kind, limit, label)) in ways().into_iter().enumerate() {
        let path = archive(&dir, kind);
        let (dest, outside) = destination(&dir, &index.to_string());
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o700)).unwrap();
        let before = std::fs::metadata(&outside).unwrap().modified().unwrap();

        let mut options = ExtractOptions { unsafe_entries: UnsafeEntries::Skip, ..ExtractOptions::default() };
        if limit.is_some() {
            options.memory_limit = limit;
        }
        Archive::new(&path).with_extract_options(options).extract_to(&dest).unwrap_or_else(|e| panic!("{label}: {e}"));

        // The archive's `sub/` has the mode and time of the source's, and
        // would have given them to whatever the link names.
        let after = std::fs::metadata(&outside).unwrap();
        assert_eq!(after.permissions().mode() & 0o777, 0o700, "{label}: the mode of a directory outside the destination was changed");
        assert_eq!(after.modified().unwrap(), before, "{label}: the time of a directory outside the destination was changed");
    }
}
