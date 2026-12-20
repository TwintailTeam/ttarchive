mod common;

use std::io::Read;
use std::path::Path;

use common::TempDir;
use ttarchive::codecs::Level;
use ttarchive::codecs::lzma::lzma2;
use ttarchive::crypto::Password;
use ttarchive::sevenz::SevenZReader;
use ttarchive::sevenz::spec::Branch;
use ttarchive::sevenz::writer::{Filter, Item, Options, SevenZWriter};
use ttarchive::{Archive, ArchiveType};

/// The dictionary the writer gives a folder at [`Level::Fast`], and so the
/// block its data is cut into.
const DICTIONARY: u32 = 1 << 20;

fn item(name: &str) -> Item { Item { name: name.into(), mtime: Some(1_700_000_000), mtime_nanos: 0, attributes: Some(0x20) } }

fn read_all(path: &Path, password: Option<&str>) -> Vec<(String, Vec<u8>)> {
    let reader = SevenZReader::open_with(path, password.map(Password::from)).unwrap();
    let names: Vec<String> = reader.header().files.iter().map(|file| file.name.clone()).collect();
    reader
        .locations()
        .unwrap()
        .iter()
        .map(|location| {
            let mut data = Vec::new();
            reader.entry_reader(location).unwrap().read_to_end(&mut data).unwrap();
            (names[location.file].clone(), data)
        })
        .collect()
}

/// Prose with a stretch of noise in it, so that some chunks pack and some
/// are stored.
fn mixed(len: usize, seed: u32) -> Vec<u8> {
    let mut data = common::compressible(len);
    let noise = common::pseudo_random(len / 6, seed);
    let at = len / 2;
    let end = (at + noise.len()).min(len);
    data[at..end].copy_from_slice(&noise[..end - at]);
    data
}

fn write(path: &Path, options: Options, threads: usize, files: &[(String, Vec<u8>)]) {
    let mut writer = SevenZWriter::new(std::fs::File::create(path).unwrap(), options).unwrap();
    writer.set_threads(threads);
    for (name, data) in files {
        writer.add_stream(&item(name), &mut &data[..], data.len() as u64).unwrap();
    }
    writer.finish().unwrap();
}

fn accepted_by_7zz(path: &Path, password: Option<&str>, label: &str) {
    if !common::have("7zz") {
        return;
    }
    let tested = std::process::Command::new("7zz").arg("t").arg(format!("-p{}", password.unwrap_or("none"))).arg(path).output().unwrap();
    assert!(tested.status.success(), "{label}: 7zz t refused it:\n{}", String::from_utf8_lossy(&tested.stdout));
}

#[test]
fn an_archive_is_the_same_bytes_on_any_number_of_threads() {
    let dir = TempDir::new("sz-blocks-same");
    let block = lzma2::block_size(DICTIONARY);

    // One file to a folder, so that each length meets the block's edge on
    // its own; then the same files sharing folders, so that the edges fall
    // inside files and folders end partway through a block.
    let lengths = [block - 1, block, block + 1, 2 * block, 0, 2 * block + 4_321, 17];
    let files: Vec<(String, Vec<u8>)> = lengths.iter().enumerate().map(|(index, len)| (format!("file-{index}.bin"), mixed(*len, index as u32 + 1))).collect();

    for (label, block_size) in [("a file to a folder", None), ("folders of 4 MiB", Some(4 << 20)), ("one folder", Some(u64::MAX))] {
        let options = Options { level: Level::Fast, block_size, ..Options::default() };

        let paths: Vec<_> = [1usize, 2, 3, 8].iter().map(|threads| (dir.join(format!("{}-{threads}.7z", label.replace(' ', "-"))), *threads)).collect();
        for (path, threads) in &paths {
            write(path, options.clone(), *threads, &files);
        }

        let first = std::fs::read(&paths[0].0).unwrap();
        for (path, threads) in &paths[1..] {
            assert!(std::fs::read(path).unwrap() == first, "{label}: {threads} threads wrote a different archive from one");
        }

        let back = read_all(&paths[3].0, None);
        let with_data: Vec<&(String, Vec<u8>)> = files.iter().filter(|(_, data)| !data.is_empty()).collect();
        assert_eq!(back.len(), with_data.len(), "{label}");
        for ((name, data), (went_in, wanted)) in back.iter().zip(with_data) {
            assert!(name == went_in && data == wanted, "{label}: {name} did not come back as it went in");
        }

        accepted_by_7zz(&paths[3].0, None, label);
    }
}

#[test]
fn a_folder_in_blocks_can_be_filtered_and_encrypted() {
    let dir = TempDir::new("sz-blocks-sealed");
    let block = lzma2::block_size(DICTIONARY);

    let mut code = common::machine_code();
    while code.len() < 2 * block + 99 {
        code.extend_from_within(..);
    }
    code.truncate(2 * block + 99);
    let files = vec![("code.bin".to_string(), code), ("prose.txt".to_string(), mixed(block + 5, 9)), ("exact.bin".to_string(), mixed(block, 10))];

    for (index, filter) in [None, Some(Filter::Branch(Branch::X86)), Some(Filter::Delta(4))].into_iter().enumerate() {
        for password in [None, Some("pw")] {
            let label = format!("{filter:?} {}", if password.is_some() { "encrypted" } else { "plain" });
            let options = Options { level: Level::Fast, filter, password: password.map(Password::from), encrypt_header: password.is_some(), block_size: Some(3 << 20), ..Options::default() };

            let path = dir.join(format!("sealed-{index}-{}.7z", password.is_some()));
            write(&path, options, 4, &files);

            let back = read_all(&path, password);
            assert_eq!(back.len(), files.len(), "{label}");
            for ((name, data), (went_in, wanted)) in back.iter().zip(&files) {
                assert!(name == went_in && data == wanted, "{label}: {name} did not come back as it went in");
            }
            accepted_by_7zz(&path, password, &label);
        }
    }
}

#[test]
fn one_large_file_packs_to_the_same_archive_on_one_thread_and_on_many() {
    let dir = TempDir::new("sz-blocks-large");
    let block = lzma2::block_size(DICTIONARY);

    let data = mixed(7 * block + 123_457, 3);
    let source = dir.write("src/large.bin", &data);
    dir.write("src/small.txt", b"beside it");
    let source = source.parent().unwrap().to_path_buf();

    let pack = |threads: usize| {
        let archive = dir.join(format!("large-{threads}.7z"));
        Archive::new(&archive).set_type(ArchiveType::SevenZ).set_level(Level::Fast).set_threads(Some(threads)).create_from([&source]).unwrap();
        archive
    };

    let (one, many) = (pack(1), pack(6));
    assert!(std::fs::read(&one).unwrap() == std::fs::read(&many).unwrap(), "six threads wrote a different archive from one");

    let out = dir.join("out");
    Archive::new(&many).extract_to(&out).unwrap();
    assert!(std::fs::read(out.join("src/large.bin")).unwrap() == data);
    assert_eq!(std::fs::read(out.join("src/small.txt")).unwrap(), b"beside it");

    if common::have("7zz") {
        let theirs = dir.join("theirs");
        let status = std::process::Command::new("7zz").arg("x").arg("-bso0").arg("-bsp0").arg(format!("-o{}", theirs.display())).arg(&many).status().unwrap();
        assert!(status.success(), "7zz x refused it");
        assert!(std::fs::read(theirs.join("src/large.bin")).unwrap() == data, "7zz unpacked something else");
    }
}
