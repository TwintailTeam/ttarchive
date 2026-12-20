mod common;

use std::io::Read;

use common::{TempDir, compressible};
use ttarchive::Archive;
use ttarchive::codecs::bzip2::{self, Bzip2Reader};

fn fixture(name: &str) -> Vec<u8> { std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bzip2").join(name)).unwrap() }

#[test]
fn a_block_with_the_randomised_bit_of_bzip2_0_9_0_is_decoded() {
    // One block with the flag set, built by mk_randomised.py beside it
    // and checked there against `bzip2 -dc`.
    let plain = bzip2::decompress(&fixture("randomised.bz2"), 0).unwrap();
    assert_eq!(plain.len(), 34_488);
    assert_eq!(ttarchive::utils::crc32::checksum(&plain), 0xd15e_95b4);
    assert!(plain.starts_with(b"zeta gamma eta alpha beta beta zeta"));
}

#[test]
fn bytes_after_the_last_bzip2_stream_are_passed_over_as_bzip2_itself_does() {
    let plain = compressible(120_000);
    let stream = bzip2::compress(&plain, 9).unwrap();

    for (label, tail) in [("zero padding", vec![0u8; 900]), ("a short tail", b"sig".to_vec()), ("a tail that starts like a stream", b"BZnot really".to_vec()), ("a long tail", b"-----BEGIN SIGNATURE-----".repeat(60))] {
        let mut packed = stream.clone();
        packed.extend_from_slice(&tail);
        assert!(bzip2::decompress(&packed, 0).unwrap_or_else(|e| panic!("{label}: {e}")) == plain, "{label}");
    }

    let mut two = stream.clone();
    two.extend_from_slice(&stream);
    two.extend_from_slice(b"tail");
    assert_eq!(bzip2::decompress(&two, 0).unwrap().len(), 2 * plain.len(), "a second stream still counts");

    let mut broken = stream.clone();
    broken.extend_from_slice(&stream[..stream.len() / 2]);
    bzip2::decompress(&broken, 0).expect_err("half a second stream was accepted");
    bzip2::decompress(b"not bzip2 from the first byte", 0).expect_err("a stream that never starts was accepted");
}

#[test]
fn a_tarball_with_bytes_after_its_bzip2_stream_lists_and_extracts_alike() {
    let dir = TempDir::new("bzip2-trailing");
    dir.write("src/a.txt", compressible(200_000));
    dir.write("src/b.txt", b"beta");

    let archive = dir.join("a.tar.bz2");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();
    let mut bytes = std::fs::read(&archive).unwrap();
    bytes.extend_from_slice(b"appended by some transfer tool\n");
    std::fs::write(&archive, bytes).unwrap();

    assert_eq!(Archive::new(&archive).entries().unwrap().iter().filter(|e| !e.name.ends_with('/')).count(), 2);
    assert_eq!(Archive::new(&archive).extract_to(dir.join("out")).unwrap().files, 2);
}

#[test]
fn a_block_that_fails_its_checksum_is_never_handed_out_however_often_the_reader_is_asked() {
    let plain = compressible(400_000);
    let mut packed = bzip2::compress(&plain, 1).unwrap();
    let last_block = packed.windows(6).rposition(|w| w == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]).expect("a byte-aligned block header");
    assert!(last_block > 4, "the stream should hold more than one block");
    packed[last_block + 6] ^= 0xff;

    let mut reader = Bzip2Reader::new(packed.as_slice());
    let mut got = Vec::new();
    reader.read_to_end(&mut got).expect_err("the damaged block was accepted");
    assert!(plain.starts_with(&got), "bytes from the failed block were handed out");

    let mut more = [0u8; 4096];
    for attempt in 0..3 {
        assert!(reader.read(&mut more).is_err(), "read {attempt} after the failure returned data");
    }
}
