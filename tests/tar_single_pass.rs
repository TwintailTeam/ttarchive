//! A compressed tarball too large to hold in memory is extracted in one pass,
//! each file written as its bytes are decoded. A smaller one is read whole,
//! planned, and written by several threads. The two must not be tellable
//! apart by what they leave behind, so every case here is run both ways: once
//! as it comes, and once with a memory limit small enough to force the pass.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::{TempDir, compressible, pseudo_random};
use ttarchive::codecs::Level;
use ttarchive::codecs::gzip::{self, Member};
use ttarchive::platform::EntryMeta;
use ttarchive::tar::TarWriter;
use ttarchive::tar::header::{self, Format, Header, Kind};
use ttarchive::{Archive, Error, ExtractOptions, ExtractSummary, Overwrite, UnsafeEntries};

enum Piece<'a> {
    File(&'a str, &'a [u8]),
    Dir(&'a str),
    Symlink(&'a str, &'a str),
    HardLink(&'a str, &'a str),
    Fifo(&'a str),
}

fn tarball(dir: &TempDir, name: &str, pieces: &[Piece<'_>]) -> PathBuf {
    let mut tar = TarWriter::new(Vec::new());
    for piece in pieces {
        match piece {
            Piece::File(name, body) => tar.add_entry(name, &EntryMeta::file(), body, "").unwrap(),
            Piece::Dir(name) => tar.add_entry(name, &EntryMeta::directory(), b"", "").unwrap(),
            Piece::Symlink(name, target) => tar.add_entry(name, &EntryMeta::symlink(), b"", target).unwrap(),
            Piece::HardLink(name, target) => tar.add_hard_link(name, &EntryMeta::file(), target).unwrap(),
            Piece::Fifo(name) => tar.write_data(&header::write(&Header { name: name.as_bytes().to_vec(), kind: Kind::Fifo, format: Format::Pax, ..Header::default() })).unwrap(),
        }
    }
    dir.write(name, gzip::compress(&tar.finish().unwrap(), Level::Fast, &Member::default()).unwrap())
}

fn tree(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(listing) = std::fs::read_dir(&dir) else { continue };
        for entry in listing {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            let found = std::fs::symlink_metadata(&path).unwrap();
            if found.is_symlink() {
                out.insert(name, format!("link to {}", std::fs::read_link(&path).unwrap().display()));
            } else if found.is_dir() {
                out.insert(name, "directory".into());
                stack.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                out.insert(name, format!("{} bytes, crc {:08x}", bytes.len(), ttarchive::utils::crc32::checksum(&bytes)));
            }
        }
    }
    out
}

fn outcome(result: &Result<ExtractSummary, Error>) -> String {
    match result {
        Ok(s) => format!("files {} directories {} symlinks {} hardlinks {} specials {} skipped {} refused {} bytes {}", s.files, s.directories, s.symlinks, s.hardlinks, s.specials, s.skipped, s.refused, s.bytes),
        Err(Error::UnsafeEntryPath { reason, .. }) => format!("unsafe: {reason:?}"),
        Err(Error::Io(error)) => format!("i/o: {:?}", error.kind()),
        Err(other) => format!("error: {}", std::mem::discriminant(other) == std::mem::discriminant(&Error::Cancelled)).replace("true", "cancelled").replace("false", &other.to_string()),
    }
}

/// Extract `archive` each way into a fresh copy of what `prepare` sets up.
fn each_way(archive: &Path, options: &ExtractOptions, prepare: impl Fn(&Path)) -> Vec<(&'static str, String, BTreeMap<String, String>)> {
    let dir = TempDir::new("single-pass-out");
    let mut seen = Vec::new();

    for (way, limit) in [("planned", options.memory_limit), ("in one pass", Some(700))] {
        let out = dir.join(way.replace(' ', "-"));
        std::fs::create_dir_all(&out).unwrap();
        prepare(&out);

        let result = Archive::new(archive).with_extract_options(ExtractOptions { memory_limit: limit, ..options.clone() }).extract_to(&out);
        seen.push((way, outcome(&result), tree(&out)));
    }
    seen
}

/// Extract `archive` both ways and require the same result and the same files.
fn both_ways(label: &str, archive: &Path, options: &ExtractOptions, prepare: impl Fn(&Path)) -> (String, BTreeMap<String, String>) {
    let mut seen = each_way(archive, options, prepare);

    assert_eq!(seen[0].1, seen[1].1, "{label}: the two ways report different results");
    if seen[0].1.starts_with("files ") {
        assert_eq!(seen[0].2, seen[1].2, "{label}: the two ways leave different files");
    }
    // An extraction that fails stops where it is, and the two ways get to a
    // fault in different orders: the planned one makes its links before its
    // files and finds most faults before writing anything, the single pass
    // meets each entry as it comes. What a failure leaves behind is therefore
    // not compared, only that it is the same failure.
    let (_, result, files) = seen.remove(0);
    (result, files)
}

fn defaults() -> ExtractOptions { ExtractOptions::default() }

// Counts the link among what is on disk, and only Unix promises an ordinary
// user that a link asked for is a link made.
#[cfg(unix)]
#[test]
fn an_ordinary_tree_comes_out_the_same_either_way() {
    let dir = TempDir::new("single-pass-tree");
    let big = compressible(700_000);
    let noise = pseudo_random(90_000, 3);
    let archive = tarball(&dir, "tree.tar.gz", &[Piece::Dir("top/"), Piece::File("top/a.txt", b"alpha"), Piece::Dir("top/empty/"), Piece::File("top/sub/big.txt", &big), Piece::File("top/sub/noise.bin", &noise), Piece::Symlink("top/link", "a.txt"), Piece::HardLink("top/twin.txt", "top/a.txt"), Piece::File("top/zero", b""), Piece::Fifo("top/pipe")]);

    let (result, files) = both_ways("plain", &archive, &defaults(), |_| {});
    assert_eq!(result, format!("files 4 directories 2 symlinks 1 hardlinks 1 specials 1 skipped 0 refused 0 bytes {}", 5 + big.len() + noise.len()));
    assert_eq!(files.len(), 9, "{files:?}");

    for (label, options) in [
        ("one component stripped", ExtractOptions { strip_components: 1, ..defaults() }),
        ("the shared root stripped", ExtractOptions { strip_root: true, ..defaults() }),
        ("a selection", ExtractOptions { selection: vec!["top/sub".into(), "top/zero".into()], ..defaults() }),
        ("links left out", ExtractOptions { restore_symlinks: false, ..defaults() }),
        ("one thread", ExtractOptions { threads: Some(1), ..defaults() }),
        ("nothing preserved", ExtractOptions { preserve_permissions: false, preserve_timestamps: false, ..defaults() }),
    ] {
        both_ways(label, &archive, &options, |_| {});
    }
}

#[test]
fn a_later_entry_of_the_same_name_wins_either_way() {
    let dir = TempDir::new("single-pass-twice");
    let first = compressible(40_000);
    let second = pseudo_random(25_000, 9);

    let cases: Vec<(&str, Vec<Piece<'_>>)> = vec![
        ("file then file", vec![Piece::File("d/x", &first), Piece::File("d/other", b"o"), Piece::File("d/x", &second)]),
        ("file then link", vec![Piece::File("d/real", b"r"), Piece::File("d/x", &first), Piece::Symlink("d/x", "real")]),
        ("link then file", vec![Piece::File("d/real", b"r"), Piece::Symlink("d/x", "real"), Piece::File("d/x", &second)]),
        ("file then hard link", vec![Piece::File("d/real", b"r"), Piece::File("d/x", &first), Piece::HardLink("d/x", "d/real")]),
        ("hard link then file", vec![Piece::File("d/real", b"r"), Piece::HardLink("d/x", "d/real"), Piece::File("d/x", &second)]),
        ("file then fifo", vec![Piece::Dir("d/"), Piece::File("d/x", &first), Piece::Fifo("d/x")]),
        ("three in a row", vec![Piece::File("d/x", &first), Piece::Symlink("d/x", "nowhere"), Piece::File("d/x", &second), Piece::File("d/y", b"y")]),
    ];

    for (label, pieces) in &cases {
        let archive = tarball(&dir, &format!("{}.tar.gz", label.replace(' ', "-")), pieces);
        for overwrite in [Overwrite::Always, Overwrite::Never, Overwrite::Error] {
            both_ways(&format!("{label}, {overwrite:?}"), &archive, &ExtractOptions { overwrite, ..defaults() }, |_| {});
        }
    }

    let archive = tarball(&dir, "last-wins.tar.gz", &cases[0].1);
    let (result, files) = both_ways("file then file", &archive, &defaults(), |_| {});
    assert_eq!(result, format!("files 2 directories 0 symlinks 0 hardlinks 0 specials 0 skipped 1 refused 0 bytes {}", second.len() + 1));
    assert!(files["d/x"].starts_with(&format!("{} bytes", second.len())), "{files:?}");
}

#[test]
fn files_already_in_the_destination_are_treated_the_same_either_way() {
    let dir = TempDir::new("single-pass-existing");
    let body = compressible(30_000);
    let archive = tarball(&dir, "a.tar.gz", &[Piece::File("keep/a.txt", &body), Piece::File("keep/b.txt", b"new b"), Piece::Symlink("keep/l", "a.txt"), Piece::File("blocked/inside.txt", b"x")]);

    let prepare = |out: &Path| {
        std::fs::create_dir_all(out.join("keep")).unwrap();
        std::fs::write(out.join("keep/b.txt"), b"old b").unwrap();
        std::fs::write(out.join("keep/l"), b"a file where the link goes").unwrap();
    };
    for overwrite in [Overwrite::Always, Overwrite::Never, Overwrite::Error] {
        both_ways(&format!("existing files, {overwrite:?}"), &archive, &ExtractOptions { overwrite, ..defaults() }, prepare);
    }

    let blocked = |out: &Path| std::fs::write(out.join("blocked"), b"a file where a directory is needed").unwrap();
    for overwrite in [Overwrite::Always, Overwrite::Never, Overwrite::Error] {
        both_ways(&format!("a blocked directory, {overwrite:?}"), &archive, &ExtractOptions { overwrite, ..defaults() }, blocked);
    }
}

// The planned way finds a link by looking for it on disk, so this too needs
// links that are really made.
#[cfg(unix)]
#[test]
fn unsafe_entries_are_refused_or_skipped_the_same_either_way() {
    let dir = TempDir::new("single-pass-unsafe");
    let filler = compressible(20_000);

    let cases: Vec<(&str, Vec<Piece<'_>>)> = vec![
        ("a name that climbs out", vec![Piece::File("ok.txt", &filler), Piece::File("../escaped.txt", b"x"), Piece::File("after.txt", b"y")]),
        ("an absolute name", vec![Piece::File("ok.txt", &filler), Piece::File("/tmp/ttarchive-absolute", b"x")]),
        ("a link that points out", vec![Piece::File("ok.txt", &filler), Piece::Symlink("out", "../../elsewhere"), Piece::File("after.txt", b"y")]),
        ("a file stored beneath a link", vec![Piece::Dir("real/"), Piece::Symlink("x", "real"), Piece::File("x/through.txt", &filler), Piece::File("after.txt", b"y")]),
        ("a link climbing through a link", vec![Piece::Dir("d/"), Piece::Symlink("d/up", ".."), Piece::Symlink("m", "d/up/.."), Piece::File("ok.txt", &filler)]),
        ("a hard link to a name that climbs out", vec![Piece::File("ok.txt", &filler), Piece::HardLink("h", "../../etc/passwd")]),
    ];

    let nothing_escaped = |label: &str, files: &BTreeMap<String, String>| {
        let through_a_link = files.get("x").is_some_and(|x| x.starts_with("link")) && files.keys().any(|name| name.ends_with("through.txt"));
        assert!(!through_a_link && !files.keys().any(|name| name.contains("escaped")), "{label}: {files:?}");
    };

    for (label, pieces) in &cases {
        let archive = tarball(&dir, &format!("{}.tar.gz", label.replace(' ', "-")), pieces);
        for unsafe_entries in [UnsafeEntries::Refuse, UnsafeEntries::Skip] {
            let options = ExtractOptions { unsafe_entries, ..defaults() };

            // One archive cannot have both a link and a file beneath it. The
            // planned way makes the link and stops at the file, whatever it
            // was told about skipping; the single pass has written the file
            // into a real directory by the time it meets the link, and skips
            // or refuses the link. Either is safe, and they cannot agree.
            if *label == "a file stored beneath a link" && unsafe_entries == UnsafeEntries::Skip {
                for (way, result, files) in each_way(&archive, &options, |_| {}) {
                    nothing_escaped(&format!("{label}, {way}"), &files);
                    assert!(result.starts_with("unsafe") || result.contains("refused 1"), "{label}, {way}: {result}");
                }
                continue;
            }

            let (result, files) = both_ways(&format!("{label}, {unsafe_entries:?}"), &archive, &options, |_| {});
            nothing_escaped(label, &files);
            if unsafe_entries == UnsafeEntries::Refuse && !label.contains("hard link") {
                assert!(result.starts_with("unsafe"), "{label}: {result}");
            }
        }
    }
}

#[test]
fn hard_links_and_sparse_files_come_out_the_same_either_way() {
    let dir = TempDir::new("single-pass-links");
    let body = compressible(50_000);
    let archive = tarball(&dir, "links.tar.gz", &[Piece::HardLink("early.txt", "d/late.txt"), Piece::File("d/late.txt", &body), Piece::HardLink("d/missing.txt", "d/never.txt"), Piece::HardLink("twin.txt", "d/late.txt")]);
    let (result, files) = both_ways("hard links", &archive, &defaults(), |_| {});
    assert!(result.contains("hardlinks 2") && result.contains("skipped 1"), "{result}");
    assert_eq!(files["early.txt"], files["d/late.txt"]);

    let mut holey = vec![0u8; 6 << 20];
    holey[1 << 20..(1 << 20) + 5000].copy_from_slice(&pseudo_random(5000, 4));
    holey[(5 << 20) + 17..(5 << 20) + 9017].copy_from_slice(&pseudo_random(9000, 5));
    dir.write("src/holey.bin", &holey);
    dir.write("src/plain.txt", &body);
    let sparse = dir.join("sparse.tar.gz");
    Archive::new(&sparse).set_sparse(true).create_from([dir.join("src")]).unwrap();

    let (_, files) = both_ways("a sparse file", &sparse, &defaults(), |_| {});
    assert_eq!(files["src/holey.bin"], format!("{} bytes, crc {:08x}", holey.len(), ttarchive::utils::crc32::checksum(&holey)));
}

#[test]
fn the_hostile_tar_fixtures_fail_the_same_either_way() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hostile");
    let dir = TempDir::new("single-pass-hostile");
    let mut tried = 0;

    for entry in std::fs::read_dir(&fixtures).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|suffix| suffix != "tar") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let packed = dir.write(format!("{name}.gz"), gzip::compress(&std::fs::read(&path).unwrap(), Level::Fast, &Member::default()).unwrap());

        for unsafe_entries in [UnsafeEntries::Refuse, UnsafeEntries::Skip] {
            both_ways(&format!("{name}, {unsafe_entries:?}"), &packed, &ExtractOptions { unsafe_entries, ..defaults() }, |_| {});
        }
        tried += 1;
    }
    assert!(tried >= 4, "only {tried} hostile tar fixtures were found");
}

#[test]
fn a_tarball_too_large_to_hold_reports_progress_without_a_total_and_keeps_no_scratch_file() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    let dir = TempDir::new("single-pass-progress");
    let archive = tarball(&dir, "a.tar.gz", &[Piece::File("a.bin", &pseudo_random(600_000, 1)), Piece::File("b.bin", &pseudo_random(600_000, 2))]);

    for (limit, total_known) in [(None, true), (Some(100_000), false)] {
        let totals = Arc::new(AtomicU64::new(u64::MAX));
        let seen = totals.clone();
        let out = dir.join(format!("out-{total_known}"));
        Archive::new(&archive).set_memory_limit(limit).on_progress(move |update| seen.store(update.total_bytes, Ordering::Relaxed)).extract_to(&out).unwrap();

        assert_eq!(totals.load(Ordering::Relaxed) != 0, total_known, "a stream read once has no total to report; one held in memory does");
        let stray: Vec<_> = std::fs::read_dir(&out).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|name| name.starts_with('.')).collect();
        assert!(stray.is_empty(), "{stray:?}");
    }
}

#[test]
fn listing_a_plain_tar_reads_its_headers_and_not_the_data_between_them() {
    let dir = TempDir::new("single-pass-listing");
    let mut tar = TarWriter::new(Vec::new());
    tar.add_entry("first.bin", &EntryMeta::file(), &pseudo_random(3 << 20, 1), "").unwrap();
    tar.add_entry("second.txt", &EntryMeta::file(), b"second", "").unwrap();
    let bytes = tar.finish().unwrap();
    let archive = dir.write("a.tar", &bytes);

    let names: Vec<String> = Archive::new(&archive).entries().unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, ["first.bin", "second.txt"]);

    // A tar cut off inside an entry's data has to be noticed even though the
    // data is stepped over rather than read.
    let cut = dir.write("cut.tar", &bytes[..2 << 20]);
    Archive::new(&cut).entries().expect_err("a tar that ends inside its first entry listed cleanly");
    Archive::new(&cut).extract_to(dir.join("out")).expect_err("a tar that ends inside its first entry extracted cleanly");
}

#[test]
fn a_damaged_tail_after_the_tar_has_ended_is_noticed_when_listing_and_either_way_of_extracting() {
    let dir = TempDir::new("single-pass-tail");
    let archive = tarball(&dir, "a.tar.gz", &[Piece::File("a.bin", &pseudo_random(300_000, 1)), Piece::File("b.txt", b"b")]);

    // The last eight bytes of a gzip stream are its checksum and length,
    // well past the marker that ends the tar inside it.
    let mut bytes = std::fs::read(&archive).unwrap();
    let checksum = bytes.len() - 8;
    bytes[checksum] ^= 0x55;
    let damaged = dir.write("damaged.tar.gz", bytes);

    Archive::new(&damaged).entries().expect_err("listing passed over a gzip stream that fails its checksum");
    for (way, limit) in [("planned", None), ("in one pass", Some(700))] {
        let result = Archive::new(&damaged).set_memory_limit(limit).extract_to(dir.join(way.replace(' ', "-")));
        assert!(matches!(result, Err(Error::ChecksumMismatch { .. })), "{way}: {result:?}");
    }
}
