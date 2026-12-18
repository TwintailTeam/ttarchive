mod common;

use std::path::PathBuf;

use common::{TempDir, compressible, pseudo_random};
use ttarchive::{Archive, Error};

fn sample(dir: &TempDir) -> (PathBuf, Vec<u8>) {
    dir.write("src/prose.txt", compressible(40_000));
    dir.write("src/noise.bin", pseudo_random(9_000, 5));
    dir.write("src/empty.txt", b"");

    let archive = dir.join("sample.zip");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();
    let bytes = std::fs::read(&archive).unwrap();
    (archive, bytes)
}

fn end_record(bytes: &[u8]) -> usize { bytes.windows(4).rposition(|w| w == [0x50, 0x4b, 0x05, 0x06]).expect("an end of central directory record") }

#[test]
fn a_directory_shorter_than_the_archive_declares_is_an_error_rather_than_a_short_listing() {
    let dir = TempDir::new("ziptol-count");
    let (_, mut bytes) = sample(&dir);

    let end = end_record(&bytes);
    let declared = u16::from_le_bytes([bytes[end + 10], bytes[end + 11]]);
    for field in [end + 8, end + 10] {
        bytes[field..field + 2].copy_from_slice(&(declared + 1).to_le_bytes());
    }

    let lying = dir.write("lying.zip", &bytes);
    let error = Archive::new(&lying).entries().expect_err("one entry is missing from the directory");
    assert!(matches!(error, Error::Malformed { .. }), "{error}");
}

fn listing(archive: &std::path::Path) -> Vec<(String, u64)> { Archive::new(archive).entries().unwrap().into_iter().map(|entry| (entry.name, entry.size)).collect() }

#[test]
fn an_archive_with_data_prepended_reads_as_the_archive_it_was() {
    let dir = TempDir::new("ziptol-prefix");
    let (archive, bytes) = sample(&dir);

    let mut stubbed = b"#!/bin/sh\nexec unzip -q \"$0\"\n".to_vec();
    stubbed.extend_from_slice(&pseudo_random(70_000, 1));
    stubbed.extend_from_slice(&bytes);
    let stubbed = dir.write("stubbed.zip", &stubbed);

    assert_eq!(listing(&stubbed), listing(&archive));

    Archive::new(&stubbed).extract_to(dir.join("out")).unwrap();
    assert_eq!(common::snapshot(&dir.join("out/src")), common::snapshot(&dir.join("src")));
}

#[test]
fn bytes_after_the_end_record_do_not_hide_the_archive() {
    let dir = TempDir::new("ziptol-trailing");
    let (archive, bytes) = sample(&dir);

    for (label, tail) in [("padding", vec![0u8; 7]), ("text", b"\nsigned-off-by: nobody\n".to_vec()), ("block", pseudo_random(4096, 9))] {
        let mut padded = bytes.clone();
        padded.extend_from_slice(&tail);
        let padded = dir.write(format!("{label}.zip"), &padded);

        assert_eq!(listing(&padded), listing(&archive), "{label}");
        Archive::new(&padded).extract_to(dir.join(label)).unwrap();
        assert_eq!(common::snapshot(&dir.join(label).join("src")), common::snapshot(&dir.join("src")), "{label}");
    }
}

#[test]
fn a_file_that_only_mentions_the_end_signature_is_still_not_an_archive() {
    let dir = TempDir::new("ziptol-notzip");
    let mut bytes = pseudo_random(5_000, 2);
    bytes.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    bytes.extend_from_slice(&pseudo_random(300, 3));

    let error = Archive::new(dir.write("not.zip", &bytes)).set_type(ttarchive::ArchiveType::Zip).entries().expect_err("random bytes are not a zip");
    assert!(matches!(error, Error::Malformed { .. }), "{error}");
}

#[test]
fn an_entry_naming_the_archive_root_is_passed_over_rather_than_refused() {
    if !common::have("bsdtar") {
        return common::skip("bsdtar");
    }

    let dir = TempDir::new("ziptol-dot");
    dir.write("src/a.txt", b"alpha");
    dir.write("src/sub/b.txt", b"beta");

    let made = std::process::Command::new(common::resolve("bsdtar")).args(["-cf", "dot.zip", "--format", "zip", "-C", "src", "."]).current_dir(dir.path()).output().expect("bsdtar");
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    assert!(Archive::new(dir.join("dot.zip")).entries().unwrap().iter().any(|entry| entry.name == "./"), "bsdtar should have stored the root as ./");

    let summary = Archive::new(dir.join("dot.zip")).extract_to(dir.join("out")).unwrap();
    assert_eq!(summary.refused, 0);
    assert_eq!(common::snapshot(&dir.join("out")), common::snapshot(&dir.join("src")));
}

#[test]
fn only_overwrite_always_replaces_a_file_that_stands_where_a_directory_is_needed() {
    let dir = TempDir::new("ziptol-dirfile");
    let (archive, _) = sample(&dir);

    for policy in [ttarchive::Overwrite::Never, ttarchive::Overwrite::Error] {
        let dest = dir.join(format!("{policy:?}"));
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("src"), b"precious").unwrap();

        let result = Archive::new(&archive).set_overwrite(policy).extract_to(&dest);
        assert!(result.is_err(), "{policy:?}: the archive needs src/ to be a directory");
        assert_eq!(std::fs::read(dest.join("src")).unwrap(), b"precious", "{policy:?} promises to leave existing files alone");
    }

    let dest = dir.join("always");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("src"), b"in the way").unwrap();
    Archive::new(&archive).extract_to(&dest).unwrap();
    assert_eq!(common::snapshot(&dest.join("src")), common::snapshot(&dir.join("src")));
}
