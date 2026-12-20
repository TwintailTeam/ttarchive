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
