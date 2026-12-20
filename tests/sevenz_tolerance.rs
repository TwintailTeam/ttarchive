mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use ttarchive::Archive;
use ttarchive::sevenz::spec::{Codec, CoderId};

fn hostile(name: &str) -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hostile").join(name) }

#[test]
fn a_folder_packed_with_a_coder_from_a_fork_does_not_hide_the_rest_of_the_archive() {
    // Two folders of one file each: ok.txt is stored, zstd.txt claims the
    // Zstandard coder of the 7-Zip ZS fork.
    let archive = hostile("one_unknown_coder.7z");

    let listed: Vec<(String, u64)> = Archive::new(&archive).entries().unwrap().into_iter().map(|entry| (entry.name, entry.size)).collect();
    assert_eq!(listed, [("ok.txt".to_owned(), 5), ("zstd.txt".to_owned(), 5)]);

    let dir = TempDir::new("7z-foreign-coder");

    let chosen = dir.join("chosen");
    let summary = Archive::new(&archive).set_selection(["ok.txt"]).extract_to(&chosen).unwrap();
    assert_eq!(summary.files, 1);
    assert_eq!(std::fs::read(chosen.join("ok.txt")).unwrap().len(), 5);

    let everything = dir.join("everything");
    let error = Archive::new(&archive).extract_to(&everything).expect_err("a folder nothing here can decode was extracted");
    assert!(error.is_unsupported() && error.to_string().contains("Zstandard"), "{error}");
    assert_eq!(std::fs::read(everything.join("ok.txt")).unwrap().len(), 5, "the folder that could be read was not");
    assert!(!everything.join("zstd.txt").exists(), "a file was left for the folder that could not be read");
}

#[test]
fn a_coder_nothing_knows_is_named_by_its_id() {
    let error = Codec::from_id(CoderId::new(&[0x7F, 0x01, 0xAB]).unwrap()).unwrap_err();
    assert!(error.is_unsupported() && error.to_string().contains("7F01AB"), "{error}");
    assert_eq!(Codec::recognise(CoderId::new(&[0x7F, 0x01, 0xAB]).unwrap()), Codec::Foreign);
    assert_eq!(Codec::recognise(CoderId::new(&[0x21]).unwrap()), Codec::Lzma2);
}
