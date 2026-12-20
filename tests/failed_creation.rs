mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::TempDir;
use ttarchive::{Archive, ArchiveType, Error, Level, Method};

/// Every format that can be written, and with it the methods of ZIP and 7z
/// that are packed along a path of their own.
fn ways() -> Vec<(ArchiveType, Option<Method>, String)> {
    let mut ways: Vec<_> = ArchiveType::ALL.into_iter().filter(|kind| kind.can_write()).map(|kind| (kind, None, kind.extension().to_owned())).collect();
    for (kind, method) in [(ArchiveType::Zip, Method::Bzip2), (ArchiveType::SevenZ, Method::Deflate)] {
        ways.push((kind, Some(method), format!("{} with {method:?}", kind.extension())));
    }
    ways
}

fn archive_for(path: &Path, kind: ArchiveType, method: Option<Method>) -> Archive {
    let archive = Archive::new(path).set_type(kind);
    match method {
        Some(method) => archive.set_method(method),
        None => archive,
    }
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

fn sources(dir: &TempDir, files: usize) -> std::path::PathBuf {
    for index in 0..files {
        dir.write(format!("src/file-{index:03}.bin"), common::pseudo_random(20_000, index as u32 + 1));
    }
    dir.join("src")
}

/// Make the archive, raising the cancel flag once twenty entries are in.
fn cancelled_part_way(archive: Archive, source: &Path) -> ttarchive::Result<ttarchive::CreateSummary> {
    let flag = Arc::new(AtomicBool::new(false));
    let raised = flag.clone();
    archive
        .with_cancel(flag)
        .on_progress(move |update| {
            if update.processed_entries >= 20 {
                raised.store(true, Ordering::SeqCst);
            }
        })
        .create_from([source])
}

#[test]
fn a_cancelled_creation_leaves_nothing_where_the_archive_was_to_be() {
    let dir = TempDir::new("failed-create-cancel");
    let source = sources(&dir, 120);

    for (kind, method, label) in ways() {
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let path = out.join(format!("made{}", kind.extension()));

        let result = cancelled_part_way(archive_for(&path, kind, method), &source);
        assert!(matches!(result, Err(Error::Cancelled)), "{label}: expected Cancelled, got {result:?}");
        assert_eq!(names_in(&out), Vec::<String>::new(), "{label}: a cancelled creation left files behind");
    }
}

#[test]
fn a_cancelled_creation_leaves_the_archive_that_was_there_as_it_was() {
    let dir = TempDir::new("failed-create-keeps");
    let source = sources(&dir, 120);
    dir.write("other/one.txt", b"the archive that was there first");

    for (kind, method, label) in ways() {
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let name = format!("kept{}", kind.extension());
        let path = out.join(&name);

        archive_for(&path, kind, method).create_from([dir.join("other")]).unwrap_or_else(|e| panic!("{label}: {e}"));
        let before = std::fs::read(&path).unwrap();

        let result = cancelled_part_way(archive_for(&path, kind, method), &source);
        assert!(matches!(result, Err(Error::Cancelled)), "{label}: expected Cancelled, got {result:?}");
        assert_eq!(names_in(&out), vec![name], "{label}");
        assert!(std::fs::read(&path).unwrap() == before, "{label}: the archive that was there was changed by a creation that did not finish");

        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn a_creation_that_fails_on_an_input_leaves_nothing_behind() {
    let dir = TempDir::new("failed-create-input");
    let source = sources(&dir, 120);

    for (kind, method, label) in ways() {
        // The inputs are listed first and read afterwards. One that has
        // gone by the time it is to be read fails the archive part way.
        let doomed = dir.write("src/file-zzz.bin", common::pseudo_random(20_000, 999));
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let path = out.join(format!("made{}", kind.extension()));

        let gone = AtomicBool::new(false);
        let result = archive_for(&path, kind, method)
            .on_progress(move |_| {
                if !gone.swap(true, Ordering::SeqCst) {
                    std::fs::remove_file(&doomed).unwrap();
                }
            })
            .create_from([&source]);

        assert!(matches!(result, Err(Error::Io(_))), "{label}: expected the missing input to fail the archive, got {result:?}");
        assert_eq!(names_in(&out), Vec::<String>::new(), "{label}: a failed creation left files behind");
    }
}

#[test]
fn a_refusal_before_anything_is_written_leaves_the_archive_that_was_there() {
    let dir = TempDir::new("failed-create-refused");
    let source = sources(&dir, 4);

    // Neither format can record a hole, and both say so before they open
    // their output.
    for kind in [ArchiveType::Zip, ArchiveType::SevenZ] {
        let path = dir.join(format!("kept{}", kind.extension()));
        Archive::new(&path).create_from([&source]).unwrap();
        let before = std::fs::read(&path).unwrap();

        let result = Archive::new(&path).set_sparse(true).create_from([&source]);
        assert!(matches!(result, Err(Error::Unsupported(_))), "{kind:?}: {result:?}");
        assert!(std::fs::read(&path).unwrap() == before, "{kind:?}: a refused creation changed the archive that was there");
    }

    // An input that is not there fails the listing of what to store.
    let path = dir.join("kept.tar.gz");
    Archive::new(&path).create_from([&source]).unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(Archive::new(&path).create_from([dir.join("no-such-input")]).is_err());
    assert!(std::fs::read(&path).unwrap() == before);
}

#[test]
fn a_split_archive_that_is_cancelled_takes_its_volumes_away() {
    let dir = TempDir::new("failed-create-split");
    let source = sources(&dir, 120);
    dir.write("other/one.txt", b"the archive that was there first");

    for (kind, method) in [(ArchiveType::Zip, None), (ArchiveType::Zip, Some(Method::Store)), (ArchiveType::SevenZ, None), (ArchiveType::SevenZ, Some(Method::Store))] {
        let label = format!("{kind:?} {method:?}");
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let name = format!("set{}", kind.extension());
        let path = out.join(&name);

        // An archive in one piece under the name the set is to have.
        archive_for(&path, kind, method).create_from([dir.join("other")]).unwrap();
        let before = std::fs::read(&path).unwrap();

        let result = cancelled_part_way(archive_for(&path, kind, method).set_volume_size(256 * 1024), &source);
        assert!(matches!(result, Err(Error::Cancelled)), "{label}: expected Cancelled, got {result:?}");
        assert_eq!(names_in(&out), vec![name.clone()], "{label}: a cancelled set left volumes behind");
        assert!(std::fs::read(&path).unwrap() == before, "{label}");

        // The same set made to its end replaces it and reads back whole.
        let summary = archive_for(&path, kind, method).set_volume_size(256 * 1024).create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(summary.volumes > 1, "{label}: the input was meant to need several volumes");
        assert_eq!(names_in(&out).len(), summary.volumes as usize, "{label}: {:?}", names_in(&out));
        let first = if kind == ArchiveType::Zip { path.clone() } else { out.join(format!("{name}.001")) };
        assert_eq!(Archive::new(&first).entries().unwrap().iter().filter(|entry| entry.is_file()).count(), 120, "{label}");

        std::fs::remove_dir_all(&out).unwrap();
    }
}

#[test]
fn a_finished_archive_replaces_the_one_that_was_there_and_leaves_no_temporary() {
    let dir = TempDir::new("failed-create-replaces");
    let source = sources(&dir, 6);
    dir.write("other/one.txt", b"the archive that was there first");

    for (kind, method, label) in ways() {
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let name = format!("made{}", kind.extension());
        let path = out.join(&name);

        archive_for(&path, kind, method).create_from([dir.join("other")]).unwrap_or_else(|e| panic!("{label}: {e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let summary = archive_for(&path, kind, method).set_level(Level::Fast).create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(summary.files, 6, "{label}");
        assert_eq!(summary.archive_size, std::fs::metadata(&path).unwrap().len(), "{label}");
        assert_eq!(names_in(&out), vec![name], "{label}");
        assert_eq!(Archive::new(&path).set_type(kind).entries().unwrap().iter().filter(|entry| entry.is_file()).count(), 6, "{label}");

        // An archive kept from other users stays kept from them.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "{label}");
        }

        std::fs::remove_dir_all(&out).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn an_archive_written_through_a_link_replaces_what_the_link_names() {
    let dir = TempDir::new("failed-create-link");
    let source = sources(&dir, 6);
    std::fs::create_dir_all(dir.join("real")).unwrap();
    std::fs::create_dir_all(dir.join("out")).unwrap();

    for (index, (kind, method, label)) in ways().into_iter().enumerate() {
        let real = dir.join(format!("real/behind-{index}{}", kind.extension()));
        let link = dir.join(format!("out/link-{index}{}", kind.extension()));
        std::fs::write(&real, b"placeholder").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        archive_for(&link, kind, method).create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "{label}: the link was replaced by the archive");
        assert_eq!(Archive::new(&real).set_type(kind).entries().unwrap().iter().filter(|entry| entry.is_file()).count(), 6, "{label}");

        // A link to nothing is written through as well.
        let nowhere = dir.join(format!("out/dangling-{index}{}", kind.extension()));
        let target = dir.join(format!("real/made-through-{index}{}", kind.extension()));
        std::os::unix::fs::symlink(&target, &nowhere).unwrap();
        archive_for(&nowhere, kind, method).create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(std::fs::symlink_metadata(&nowhere).unwrap().file_type().is_symlink(), "{label}");
        assert!(target.is_file(), "{label}");
    }

    assert_eq!(names_in(&dir.join("real")).iter().filter(|name| name.ends_with(".tmp")).count(), 0);
}

#[cfg(unix)]
#[test]
fn an_archive_written_to_a_device_leaves_the_device_alone() {
    let dir = TempDir::new("failed-create-device");
    let source = sources(&dir, 6);
    use std::os::unix::fs::FileTypeExt;

    for kind in [ArchiveType::Tar, ArchiveType::TarGz] {
        Archive::new("/dev/null").set_type(kind).create_from([&source]).unwrap_or_else(|e| panic!("{kind:?}: {e}"));
        assert!(std::fs::metadata("/dev/null").unwrap().file_type().is_char_device(), "{kind:?}");

        // Cancelled, there is nothing of the archive's to remove.
        let result = Archive::new("/dev/null").set_type(kind).with_cancel(Arc::new(AtomicBool::new(true))).create_from([&source]);
        assert!(matches!(result, Err(Error::Cancelled)), "{kind:?}: {result:?}");
        assert!(std::fs::metadata("/dev/null").unwrap().file_type().is_char_device(), "{kind:?}");
    }
}

#[test]
fn an_archive_is_not_one_of_its_own_entries() {
    let dir = TempDir::new("failed-create-own");

    for (kind, method, label) in ways() {
        let source = dir.join(format!("tree-{}", label.replace([' ', '.'], "-")));
        for index in 0..5 {
            std::fs::create_dir_all(source.join("sub")).unwrap();
            std::fs::write(source.join(format!("sub/file-{index}.txt")), common::compressible(5_000 + index)).unwrap();
        }
        let name = format!("self{}", kind.extension());
        let path = source.join(&name);

        // The first time it is not there to be found; the second time it
        // is, and is to be left out all the same. Named outright, too.
        for round in 0..3 {
            let inputs = if round == 2 { vec![source.clone(), path.clone()] } else { vec![source.clone()] };
            let summary = archive_for(&path, kind, method).create_from(&inputs).unwrap_or_else(|e| panic!("{label}, round {round}: {e}"));
            assert_eq!(summary.files, 5, "{label}, round {round}");

            let entries = Archive::new(&path).set_type(kind).entries().unwrap_or_else(|e| panic!("{label}, round {round}: {e}"));
            let files: Vec<&str> = entries.iter().filter(|entry| entry.is_file()).map(|entry| entry.name.as_str()).collect();
            assert_eq!(files.len(), 5, "{label}, round {round}: {files:?}");
            assert!(files.iter().all(|file| file.ends_with(".txt")), "{label}, round {round}: {files:?}");
        }

        assert_eq!(names_in(&source), vec![name, "sub".to_owned()], "{label}");
    }
}
