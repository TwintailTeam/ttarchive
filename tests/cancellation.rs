mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::TempDir;
use ttarchive::{Archive, ArchiveType, Error};

fn corpus(dir: &TempDir) -> std::path::PathBuf {
    for index in 0..40 {
        dir.write(format!("src/file-{index:03}.bin"), common::pseudo_random(20_000, index as u32 + 1));
    }
    dir.join("src")
}

#[test]
fn a_flag_already_set_stops_every_format_before_it_writes_much() {
    let dir = TempDir::new("cancel-upfront");
    let source = corpus(&dir);

    for kind in ArchiveType::ALL.into_iter().filter(|k| k.can_write()) {
        let label = kind.extension();
        let archive = dir.join(format!("cancel{label}"));
        Archive::new(&archive).set_type(kind).create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));

        let out = dir.join(format!("out{label}"));
        let flag = Arc::new(AtomicBool::new(true));
        let result = Archive::new(&archive).set_type(kind).with_cancel(flag).extract_to(&out);

        assert!(matches!(result, Err(Error::Cancelled)), "{label}: expected Cancelled, got {result:?}");

        let written: u64 = walk(&out).iter().map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)).sum();
        assert!(written < 800_000, "{label}: cancelled extraction still wrote {written} bytes of 800000");
    }
}

#[test]
fn a_flag_raised_part_way_through_stops_the_rest() {
    let dir = TempDir::new("cancel-midway");
    let source = corpus(&dir);
    let archive = dir.join("midway.tar");
    Archive::new(&archive).create_from([&source]).unwrap();

    let out = dir.join("out");
    let flag = Arc::new(AtomicBool::new(false));
    let raised = flag.clone();

    let seen = Arc::new(AtomicBool::new(false));
    let watcher = seen.clone();
    let result = Archive::new(&archive)
        .with_cancel(flag)
        .with_progress(Arc::new(move |update: &ttarchive::ProgressUpdate<'_>| {
            if update.processed_entries >= 5 {
                watcher.store(true, Ordering::SeqCst);
                raised.store(true, Ordering::SeqCst);
            }
        }))
        .extract_to(&out);

    assert!(seen.load(Ordering::SeqCst), "the progress callback never ran, so nothing raised the flag");
    assert!(matches!(result, Err(Error::Cancelled)), "expected Cancelled, got {result:?}");
    assert!(walk(&out).len() < 40, "every entry was written even though the flag was raised part way");
}

#[test]
fn a_flag_raised_inside_one_large_entry_stops_within_that_entry() {
    let dir = TempDir::new("cancel-inside");
    let size = 12 << 20;
    dir.write("src/large.bin", common::pseudo_random(size, 5));

    for kind in ArchiveType::ALL.into_iter().filter(|k| k.can_write()) {
        let label = kind.extension();
        let archive = dir.join(format!("inside{label}"));
        Archive::new(&archive).set_type(kind).set_level(ttarchive::Level::Fast).create_from([dir.join("src")]).unwrap_or_else(|e| panic!("{label}: {e}"));

        let out = dir.join(format!("out{label}"));
        let flag = Arc::new(AtomicBool::new(false));
        let raised = flag.clone();
        let result = Archive::new(&archive)
            .set_type(kind)
            .with_cancel(flag)
            .on_progress(move |update| {
                if update.processed_bytes >= 2 << 20 {
                    raised.store(true, Ordering::SeqCst);
                }
            })
            .extract_to(&out);

        assert!(matches!(result, Err(Error::Cancelled)), "{label}: the only entry was finished after the flag went up: {result:?}");
        let written = std::fs::metadata(out.join("src/large.bin")).map(|m| m.len()).unwrap_or(0);
        assert!(written < size as u64, "{label}: all {written} bytes were written after the flag went up");
    }
}

#[test]
fn listing_a_tarball_reads_the_flag() {
    let dir = TempDir::new("cancel-list");
    dir.write("src/large.bin", common::pseudo_random(3 << 20, 9));

    for kind in ArchiveType::ALL.into_iter().filter(|k| k.can_write() && k.extension().contains("tar")) {
        let label = kind.extension();
        let archive = dir.join(format!("list{label}"));
        Archive::new(&archive).set_type(kind).set_level(ttarchive::Level::Fast).create_from([dir.join("src")]).unwrap_or_else(|e| panic!("{label}: {e}"));

        let lowered = Archive::new(&archive).with_cancel(Arc::new(AtomicBool::new(false))).entries().unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(lowered.iter().filter(|entry| entry.is_file()).count(), 1, "{label}");

        let raised = Archive::new(&archive).with_cancel(Arc::new(AtomicBool::new(true))).entries();
        assert!(matches!(raised, Err(Error::Cancelled)), "{label}: listed to the end with the flag up: {:?}", raised.map(|entries| entries.len()));
    }

    // A compressed file that holds no tar is listed by decoding it too.
    let bare = dir.write("notes.txt.gz", ttarchive::codecs::gzip::compress(&common::compressible(200_000), ttarchive::Level::Fast, &ttarchive::codecs::gzip::Member::default()).unwrap());
    assert_eq!(Archive::new(&bare).entries().unwrap().len(), 1);
    assert!(matches!(Archive::new(&bare).with_cancel(Arc::new(AtomicBool::new(true))).entries(), Err(Error::Cancelled)));
}

#[test]
fn extraction_without_a_flag_is_untouched() {
    let dir = TempDir::new("cancel-none");
    let source = corpus(&dir);
    let archive = dir.join("plain.zip");
    Archive::new(&archive).create_from([&source]).unwrap();

    let out = dir.join("out");
    let summary = Archive::new(&archive).with_cancel(Arc::new(AtomicBool::new(false))).extract_to(&out).unwrap();
    assert_eq!(summary.files, 40);
    assert_eq!(walk(&out).len(), 40);
}

fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(at) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}
