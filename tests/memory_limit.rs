mod common;

use common::TempDir;
use ttarchive::{Archive, ArchiveType, Error, ExtractOptions};

fn many_small_files(dir: &TempDir, count: usize) -> std::path::PathBuf {
    for index in 0..count {
        dir.write(format!("src/f{index:05}"), b"x");
    }
    dir.join("src")
}

#[test]
fn the_default_limit_is_one_gibibyte_and_none_removes_it() {
    assert_eq!(ExtractOptions::default().memory_limit, Some(1 << 30));

    let dir = TempDir::new("memlimit-default");
    let src = many_small_files(&dir, 50);
    let archive = dir.join("a.7z");
    Archive::new(&archive).create_from([&src]).unwrap();

    assert_eq!(Archive::new(&archive).set_memory_limit(None).entries().unwrap().iter().filter(|e| !e.name.ends_with('/')).count(), Archive::new(&archive).entries().unwrap().iter().filter(|e| !e.name.ends_with('/')).count());
}

#[test]
fn a_7z_file_table_bigger_than_the_limit_is_refused_by_name_before_it_is_built() {
    let dir = TempDir::new("memlimit-7z");
    let src = many_small_files(&dir, 3000);
    let archive = dir.join("a.7z");
    Archive::new(&archive).set_type(ArchiveType::SevenZ).create_from([&src]).unwrap();

    let roomy = Archive::new(&archive).set_memory_limit(Some(16 << 20)).entries().unwrap();
    assert!(roomy.len() >= 3000);

    for attempt in ["list", "extract"] {
        let tight = Archive::new(&archive).set_memory_limit(Some(200 * 1024));
        let error = if attempt == "list" { tight.entries().map(|_| ()).unwrap_err() } else { tight.extract_to(dir.join("out")).map(|_| ()).unwrap_err() };
        match error {
            Error::MemoryLimit { needed, limit, .. } => assert!(limit == 200 * 1024 && needed > limit, "{attempt}: needed {needed}, limit {limit}"),
            other => panic!("{attempt}: expected the memory limit to be named, got {other}"),
        }
    }
    assert!(!dir.join("out").join("src").exists(), "nothing should be extracted from an archive that was refused");
}

#[test]
fn a_tarball_whose_wrapper_declares_a_dictionary_over_the_limit_is_refused_by_name() {
    let dir = TempDir::new("memlimit-wrappers");
    dir.write("src/noise.bin", common::pseudo_random(3 << 20, 7));

    for kind in [ArchiveType::TarXz, ArchiveType::TarZst, ArchiveType::TarLzma, ArchiveType::TarLz] {
        let label = kind.extension();
        let archive = dir.join(format!("a{label}"));
        Archive::new(&archive).create_from([dir.join("src")]).unwrap_or_else(|e| panic!("{label}: {e}"));

        for attempt in ["list", "extract"] {
            let tight = Archive::new(&archive).set_memory_limit(Some(64 * 1024));
            let error = if attempt == "list" { tight.entries().map(|_| ()).unwrap_err() } else { tight.extract_to(dir.join(format!("tight{label}"))).map(|_| ()).unwrap_err() };
            assert!(matches!(error, Error::MemoryLimit { needed, limit: 65_536, .. } if needed > 65_536), "{label}, {attempt}: {error}");
        }

        for roomy in [Some(1 << 30), None] {
            let summary = Archive::new(&archive).set_memory_limit(roomy).extract_to(dir.join(format!("roomy{label}-{}", roomy.is_some()))).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(summary.files, 1, "{label}");
        }
    }
}

#[test]
fn a_zip_entry_whose_method_declares_more_memory_than_the_limit_is_refused_by_name() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/methods");
    let dir = TempDir::new("memlimit-zip-methods");

    for name in ["lzma.zip", "zstd.zip", "xz.zip", "ppmd.zip"] {
        let archive = fixtures.join(name);

        let error = Archive::new(&archive).set_memory_limit(Some(1024)).extract_to(dir.join(format!("tight-{name}"))).unwrap_err();
        assert!(matches!(error, Error::MemoryLimit { needed, limit: 1024, .. } if needed > 1024), "{name}: {error}");

        Archive::new(&archive).extract_to(dir.join(format!("default-{name}"))).unwrap_or_else(|e| panic!("{name}: {e}"));
        Archive::new(&archive).set_memory_limit(None).extract_to(dir.join(format!("unlimited-{name}"))).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn an_xz_stream_declaring_a_dictionary_of_one_and_a_half_gibibytes_needs_the_limit_lifted() {
    use std::io::Read;
    use ttarchive::codecs::xz;

    // 152 bytes that declare a 1.5 GiB dictionary and unpack to a kilobyte.
    let packed = std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/xz/dictionary_of_1536_mib.xz")).unwrap();

    let error = xz::Reader::new(packed.as_slice(), 0).limit_dictionary(1 << 30).read_to_end(&mut Vec::new()).unwrap_err();
    assert!(error.to_string().contains("1610612736 bytes of memory"), "{error}");

    let mut plain = Vec::new();
    xz::Reader::new(packed.as_slice(), 0).read_to_end(&mut plain).unwrap();
    assert_eq!(plain.len(), 1000, "the dictionary is only as large as what has been decoded, so lifting the limit costs nothing here");
}
