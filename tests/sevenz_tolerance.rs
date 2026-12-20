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

/// Store the archive's header as one more packed stream and put an encoded
/// header after it that says so, which is what packing a header means.
fn wrap_the_header_once_more(archive: &mut Vec<u8>) {
    use ttarchive::sevenz::number::put_number;
    use ttarchive::utils::crc32::checksum;

    let offset = u64::from_le_bytes(archive[12..20].try_into().unwrap());
    let size = u64::from_le_bytes(archive[20..28].try_into().unwrap());
    let inner = archive[32 + offset as usize..].to_vec();
    assert_eq!(inner.len() as u64, size, "the header should be the last thing in the file");

    let mut outer = vec![0x17, 0x06];
    put_number(&mut outer, offset);
    put_number(&mut outer, 1);
    outer.push(0x09);
    put_number(&mut outer, size);
    outer.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C]);
    put_number(&mut outer, size);
    outer.extend_from_slice(&[0x0A, 0x01]);
    outer.extend_from_slice(&checksum(&inner).to_le_bytes());
    outer.extend_from_slice(&[0x00, 0x00]);

    archive[12..20].copy_from_slice(&(offset + size).to_le_bytes());
    archive[20..28].copy_from_slice(&(outer.len() as u64).to_le_bytes());
    archive[28..32].copy_from_slice(&checksum(&outer).to_le_bytes());
    let start = checksum(&archive[12..32]);
    archive[8..12].copy_from_slice(&start.to_le_bytes());
    archive.extend_from_slice(&outer);
}

#[test]
fn a_header_packed_more_than_once_is_unwrapped_as_far_as_it_goes_but_not_for_ever() {
    let dir = TempDir::new("7z-nested-header");
    for index in 0..40 {
        dir.write(format!("src/file-{index:02}.txt"), format!("contents of file {index}"));
    }
    let archive = dir.join("a.7z");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();

    let mut bytes = std::fs::read(&archive).unwrap();
    let plain = Archive::new(&archive).entries().unwrap().len();
    assert!(plain >= 40);

    // The writer packs the header once. Three more layers still open.
    for layers in 2..=4 {
        wrap_the_header_once_more(&mut bytes);
        let wrapped = dir.write(format!("wrapped-{layers}.7z"), &bytes);
        assert_eq!(Archive::new(&wrapped).entries().unwrap_or_else(|e| panic!("{layers} layers: {e}")).len(), plain, "{layers} layers");

        let out = dir.join(format!("out-{layers}"));
        assert_eq!(Archive::new(&wrapped).extract_to(&out).unwrap().files, 40, "{layers} layers");
    }

    wrap_the_header_once_more(&mut bytes);
    let too_deep = dir.write("wrapped-5.7z", &bytes);
    let error = Archive::new(&too_deep).entries().expect_err("a header five layers deep was unwrapped");
    assert!(matches!(error, ttarchive::Error::Malformed { .. }) && error.to_string().contains("wrapped"), "{error}");
}

#[test]
fn a_coder_asking_for_more_memory_than_the_limit_is_refused_by_name_and_allowed_once_the_limit_is_lifted() {
    use ttarchive::Error;

    // Each holds five bytes behind a coder that declares a dictionary or
    // model of 1.5 GiB or more.
    for (name, least) in [("lzma2_dict1g5.7z", 3u64 << 29), ("lzma2_dict4g.7z", u32::MAX as u64), ("lzma_dict4g.7z", u32::MAX as u64), ("ppmd_mem4g.7z", 1 << 31)] {
        let archive = hostile(name);
        let dir = TempDir::new("7z-coder-memory");

        assert_eq!(Archive::new(&archive).entries().unwrap().len(), 1, "{name}: listing needs no coder");

        match Archive::new(&archive).extract_to(dir.join("default")).expect_err(&format!("{name} was decoded under the default limit")) {
            Error::MemoryLimit { needed, limit, .. } => assert!(limit == 1 << 30 && needed >= least, "{name}: needed {needed}, limit {limit}"),
            other => panic!("{name}: expected the memory limit to be named, got {other}"),
        }

        match Archive::new(&archive).set_memory_limit(Some(64 << 20)).extract_to(dir.join("tight")).expect_err(&format!("{name} was decoded under a 64 MiB limit")) {
            Error::MemoryLimit { limit, .. } => assert_eq!(limit, 64 << 20, "{name}"),
            other => panic!("{name}: expected the memory limit to be named, got {other}"),
        }

        // The dictionary is only ever as large as what has been decoded, so
        // lifting the limit costs nothing for five bytes. PPMd sets its whole
        // model aside at once and keeps a ceiling of its own.
        let lifted = Archive::new(&archive).set_memory_limit(None).extract_to(dir.join("lifted"));
        if name.starts_with("ppmd") {
            assert!(lifted.is_err_and(|error| error.is_unsupported()), "{name}");
        } else {
            assert_eq!(lifted.unwrap_or_else(|e| panic!("{name}: {e}")).bytes, 5, "{name}");
        }
    }
}
