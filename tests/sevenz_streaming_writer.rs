mod common;

use std::io::Read;
use std::path::Path;

use common::TempDir;
use ttarchive::crypto::Password;
use ttarchive::sevenz::SevenZReader;
use ttarchive::sevenz::spec::Branch;
use ttarchive::sevenz::writer::{Filter, Item, Options, Packing, SevenZWriter};

fn item(name: &str) -> Item { Item { name: name.into(), mtime: Some(1_700_000_000), mtime_nanos: 0, attributes: Some(0x20) } }

/// Hands out its bytes in pieces of ever-changing size, so that nothing in
/// the writer can lean on where one read ends and the next begins.
struct Ragged<'a> {
    data: &'a [u8],
    at: usize,
    step: usize,
}

impl Read for Ragged<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.step = self.step * 31 % 7919 + 1;
        let take = self.step.min(buf.len()).min(self.data.len() - self.at);
        buf[..take].copy_from_slice(&self.data[self.at..self.at + take]);
        self.at += take;
        Ok(take)
    }
}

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

#[test]
fn every_coder_and_filter_gives_back_what_it_was_fed_in_pieces() {
    let dir = TempDir::new("sz-stream-pieces");

    let mut code = common::machine_code();
    while code.len() < 700_000 {
        code.extend_from_within(..);
    }
    code.truncate(700_003);
    let prose = common::compressible(300_000);
    let small = b"three files share each folder".to_vec();

    let packings = [Packing::Lzma2, Packing::Deflate, Packing::Bzip2, Packing::Copy];
    let filters = [None, Some(Filter::Branch(Branch::X86)), Some(Filter::Branch(Branch::Arm64)), Some(Filter::Delta(3)), Some(Filter::Swap4)];

    let mut index = 0;
    for packing in packings {
        for filter in filters {
            for password in [None, Some("pw")] {
                index += 1;
                let label = format!("{packing:?} {filter:?} {}", if password.is_some() { "encrypted" } else { "plain" });
                let path = dir.join(format!("a{index}.7z"));

                let options = Options { packing, filter, password: password.map(Password::from), encrypt_header: password.is_some(), ..Options::default() };
                let mut writer = SevenZWriter::new(std::fs::File::create(&path).unwrap(), options).unwrap();
                writer.add_stream(&item("code.bin"), &mut Ragged { data: &code, at: 0, step: index }, code.len() as u64).unwrap();
                writer.add_file(&item("small.txt"), &small).unwrap();
                writer.add_stream(&item("prose.txt"), &mut Ragged { data: &prose, at: 0, step: 7 * index }, prose.len() as u64).unwrap();
                writer.finish().unwrap();

                let back = read_all(&path, password);
                assert_eq!(back.len(), 3, "{label}");
                assert!(back[0].1 == code && back[1].1 == small && back[2].1 == prose, "{label}: what came back is not what went in");

                if common::have("7zz") {
                    let tested = std::process::Command::new("7zz").arg("t").arg(format!("-p{}", password.unwrap_or("none"))).arg(&path).output().unwrap();
                    assert!(tested.status.success(), "{label}: 7zz t refused it:\n{}", String::from_utf8_lossy(&tested.stdout));
                }
            }
        }
    }
}
