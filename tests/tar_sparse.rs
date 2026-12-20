mod common;

use common::{TempDir, pseudo_random};
use ttarchive::Archive;

fn holes_are_kept(dir: &TempDir) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let probe = dir.join("probe");
        std::fs::File::create(&probe).unwrap().set_len(8 << 20).unwrap();
        std::fs::metadata(&probe).unwrap().blocks() < 64
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}

fn holey(len: usize, islands: &[(usize, usize)]) -> Vec<u8> {
    let mut data = vec![0u8; len];
    for (index, &(at, size)) in islands.iter().enumerate() {
        data[at..at + size].copy_from_slice(&pseudo_random(size, index as u32 + 1));
    }
    data
}

#[test]
fn sparse_files_round_trip_whatever_their_holes_look_like() {
    let dir = TempDir::new("sparse-shapes");
    let mib = 1 << 20;

    let shapes: Vec<(&str, Vec<u8>)> = vec![
        ("hole-at-each-end", holey(4 * mib, &[(mib, 70_000)])),
        ("data-at-each-end", holey(4 * mib, &[(0, 5000), (4 * mib - 3000, 3000)])),
        ("all-zeros", vec![0u8; 2 * mib]),
        ("many-islands", holey(8 * mib, &(0..60).map(|i| (i * 130_000 + 777, 900 + i * 13)).collect::<Vec<_>>())),
        ("gaps-shorter-than-a-block", holey(2 * mib, &[(100, 300), (600, 300), (mib, 10), (mib + 400, 10)])),
        ("one-byte-at-the-very-end", holey(3 * mib, &[(3 * mib - 1, 1)])),
        ("an-island-across-the-copy-buffer", holey(6 * mib, &[(mib - 5, 3 * mib)])),
    ];
    for (name, data) in &shapes {
        dir.write(format!("src/{name}.bin"), data);
    }

    let archive = dir.join("s.tar");
    Archive::new(&archive).set_sparse(true).create_from([dir.join("src")]).unwrap();
    let dense: usize = shapes.iter().map(|(_, data)| data.len()).sum();
    assert!((std::fs::metadata(&archive).unwrap().len() as usize) < dense / 4, "the holes were stored");

    for threads in [1, 4] {
        let out = dir.join(format!("out-{threads}"));
        Archive::new(&archive).set_threads(Some(threads)).extract_to(&out).unwrap();
        for (name, data) in &shapes {
            assert!(std::fs::read(out.join(format!("src/{name}.bin"))).unwrap() == *data, "{name} came back different with {threads} threads");
        }
    }

    let packed = dir.join("s.tar.xz");
    Archive::new(&packed).set_sparse(true).create_from([dir.join("src")]).unwrap();
    let out = dir.join("out-xz");
    Archive::new(&packed).extract_to(&out).unwrap();
    for (name, data) in &shapes {
        assert!(std::fs::read(out.join(format!("src/{name}.bin"))).unwrap() == *data, "{name} came back different through xz");
    }
}

#[test]
fn an_extracted_sparse_file_keeps_its_holes_on_disk() {
    let dir = TempDir::new("sparse-on-disk");
    if !holes_are_kept(&dir) {
        eprintln!("skipping: this file system stores holes as zeros");
        return;
    }

    dir.write("src/big.bin", holey(64 << 20, &[(1 << 20, 4096), (40 << 20, 4096)]));
    let archive = dir.join("s.tar");
    Archive::new(&archive).set_sparse(true).create_from([dir.join("src")]).unwrap();
    Archive::new(&archive).extract_to(dir.join("out")).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let restored = std::fs::metadata(dir.join("out/src/big.bin")).unwrap();
        assert_eq!(restored.len(), 64 << 20);
        assert!(restored.blocks() * 512 < 1 << 20, "64 MiB of holes took {} bytes on disk", restored.blocks() * 512);
    }
}
