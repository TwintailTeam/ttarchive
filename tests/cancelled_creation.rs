mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::TempDir;
use ttarchive::{Archive, ArchiveType, Error, Level, Method};

fn ways() -> Vec<(ArchiveType, Option<Method>, String)> {
    let mut ways: Vec<_> = ArchiveType::ALL.into_iter().filter(|kind| kind.can_write()).map(|kind| (kind, None, kind.extension().to_owned())).collect();
    for (kind, method) in [(ArchiveType::Zip, Method::Bzip2), (ArchiveType::Zip, Method::Store), (ArchiveType::SevenZ, Method::Deflate), (ArchiveType::SevenZ, Method::Bzip2), (ArchiveType::SevenZ, Method::Store), (ArchiveType::Zip, Method::Ppmd), (ArchiveType::SevenZ, Method::Ppmd), (ArchiveType::Zip, Method::Deflate64), (ArchiveType::Zip, Method::Lzma), (ArchiveType::Zip, Method::Xz), (ArchiveType::Zip, Method::Zstd), (ArchiveType::SevenZ, Method::Lzma), (ArchiveType::SevenZ, Method::Deflate64)] {
        ways.push((kind, Some(method), format!("{} with {method:?}", kind.extension())));
    }
    ways
}

fn archive_for(path: &std::path::Path, kind: ArchiveType, method: Option<Method>) -> Archive {
    let archive = Archive::new(path).set_type(kind);
    match method {
        Some(method) => archive.set_method(method),
        None => archive,
    }
}

#[test]
fn a_flag_already_set_stops_the_creation_of_every_format() {
    let dir = TempDir::new("cancel-create-upfront");
    for index in 0..12 {
        dir.write(format!("src/file-{index:02}.bin"), common::pseudo_random(30_000, index + 1));
    }

    for (kind, method, label) in ways() {
        for level in [Level::None, Level::Fast, Level::Default] {
            if level == Level::None && method.is_some() {
                continue;
            }
            let path = dir.join(format!("upfront{}", kind.extension()));
            let result = archive_for(&path, kind, method).set_level(level).with_cancel(Arc::new(AtomicBool::new(true))).create_from([dir.join("src")]);
            assert!(matches!(result, Err(Error::Cancelled)), "{label}, {level:?}: expected Cancelled, got {result:?}");
        }
    }
}

#[test]
fn a_flag_raised_between_entries_stops_the_rest() {
    let dir = TempDir::new("cancel-create-between");
    let files = 200u64;
    for index in 0..files {
        dir.write(format!("src/file-{index:03}.txt"), common::compressible(3_000 + index as usize));
    }

    for (kind, method, label) in ways() {
        let path = dir.join(format!("between{}", kind.extension()));
        let flag = Arc::new(AtomicBool::new(false));
        let raised = flag.clone();
        let furthest = Arc::new(AtomicU64::new(0));
        let seen = furthest.clone();

        let result = archive_for(&path, kind, method)
            .with_cancel(flag)
            .on_progress(move |update| {
                seen.fetch_max(update.processed_entries, Ordering::SeqCst);
                if update.processed_entries >= 20 {
                    raised.store(true, Ordering::SeqCst);
                }
            })
            .create_from([dir.join("src")]);

        assert!(matches!(result, Err(Error::Cancelled)), "{label}: expected Cancelled, got {result:?}");
        let furthest = furthest.load(Ordering::SeqCst);
        assert!((20..files).contains(&furthest), "{label}: {furthest} of {files} entries were finished, so the flag was not what stopped it");
    }
}

fn patience() -> Duration { if cfg!(debug_assertions) { Duration::from_secs(60) } else { Duration::from_secs(3) } }

#[cfg(unix)]
#[test]
fn a_flag_raised_inside_one_endless_file_stops_every_format_promptly() {
    let dir = TempDir::new("cancel-create-endless");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let endless = std::fs::File::create(dir.join("src/endless.bin")).unwrap();
    if endless.set_len(64 << 30).is_err() {
        eprintln!("skipping: this file system will not hold a 64 GiB hole");
        return;
    }
    drop(endless);

    for (kind, method, label) in ways() {
        for level in [Level::Fast, Level::Default] {
            let path = dir.join(format!("endless{}", kind.extension()));
            let flag = Arc::new(AtomicBool::new(false));
            let raised_at: Arc<std::sync::Mutex<Option<Instant>>> = Arc::new(std::sync::Mutex::new(None));

            let raise = {
                let (flag, raised_at) = (flag.clone(), raised_at.clone());
                move || {
                    let mut at = raised_at.lock().unwrap();
                    if at.is_none() {
                        *at = Some(Instant::now());
                        flag.store(true, Ordering::SeqCst);
                    }
                }
            };

            let by_bytes = raise.clone();
            let archive = archive_for(&path, kind, method).set_level(level).set_threads(Some(3)).with_cancel(flag.clone()).on_progress(move |update| {
                if update.processed_bytes >= 48 << 20 {
                    by_bytes();
                }
            });

            let finished = Arc::new(AtomicBool::new(false));
            let timer = {
                let finished = finished.clone();
                std::thread::spawn(move || {
                    let started = Instant::now();
                    while started.elapsed() < Duration::from_millis(300) && !finished.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    raise();
                })
            };

            let result = archive.create_from([dir.join("src")]);
            let returned = Instant::now();
            finished.store(true, Ordering::SeqCst);
            timer.join().unwrap();

            assert!(matches!(result, Err(Error::Cancelled)), "{label}, {level:?}: expected Cancelled, got {result:?}");
            let waited = returned.saturating_duration_since(raised_at.lock().unwrap().expect("the flag was raised"));
            assert!(waited < patience(), "{label}, {level:?}: the creation went on for {waited:?} after its flag was raised");
        }
    }
}

#[test]
fn a_small_lzma_tarball_is_cancelled_while_it_is_compressed() {
    let dir = TempDir::new("cancel-create-lzma");
    dir.write("src/noise.bin", common::two_symbol(6 << 20, 3));

    let flag = Arc::new(AtomicBool::new(false));
    let raised = flag.clone();
    let timer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        raised.store(true, Ordering::SeqCst);
        Instant::now()
    });

    let result = Archive::new(dir.join("small.tar.lzma")).with_cancel(flag).create_from([dir.join("src")]);
    let returned = Instant::now();
    let raised_at = timer.join().unwrap();

    assert!(matches!(result, Err(Error::Cancelled)), "expected Cancelled, got {result:?}");
    let waited = returned.saturating_duration_since(raised_at);
    assert!(waited < patience(), "the creation went on for {waited:?} after its flag was raised");
}

#[test]
fn a_block_of_noise_shared_by_several_threads_is_cancelled_while_it_is_packed() {
    let dir = TempDir::new("cancel-create-noise");
    dir.write("src/noise.bin", common::incompressible(20 << 20, 11));

    for threads in [1, 2, 8] {
        let flag = Arc::new(AtomicBool::new(false));
        let raised = flag.clone();
        let timer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            raised.store(true, Ordering::SeqCst);
            Instant::now()
        });

        let result = Archive::new(dir.join("noise.7z")).set_threads(Some(threads)).with_cancel(flag).create_from([dir.join("src")]);
        let returned = Instant::now();
        let raised_at = timer.join().unwrap();

        assert!(matches!(result, Err(Error::Cancelled)), "{threads} threads: expected Cancelled, got {result:?}");
        let waited = returned.saturating_duration_since(raised_at);
        assert!(waited < patience(), "{threads} threads: the creation went on for {waited:?} after its flag was raised");
    }
}

#[test]
fn a_flag_that_stays_down_changes_nothing() {
    let dir = TempDir::new("cancel-create-none");
    for index in 0..30 {
        dir.write(format!("src/file-{index:02}.txt"), common::compressible(40_000 + index as usize * 977));
    }
    dir.write("large/large.bin", common::compressible((8 << 20) + 4096));

    for (kind, method, label) in ways() {
        let plain = dir.join(format!("plain{}", kind.extension()));
        let watched = dir.join(format!("watched{}", kind.extension()));
        let inputs = if kind == ArchiveType::Zip { vec![dir.join("src"), dir.join("large")] } else { vec![dir.join("src")] };

        let summary = archive_for(&plain, kind, method).set_level(Level::Fast).create_from(&inputs).unwrap_or_else(|e| panic!("{label}: {e}"));
        let same = archive_for(&watched, kind, method).set_level(Level::Fast).with_cancel(Arc::new(AtomicBool::new(false))).create_from(&inputs).unwrap_or_else(|e| panic!("{label}: {e}"));

        assert_eq!(summary, same, "{label}");
        assert!(std::fs::read(&plain).unwrap() == std::fs::read(&watched).unwrap(), "{label}: the archive is not the same bytes with a flag as without");
    }
}
