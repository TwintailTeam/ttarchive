mod common;

use std::io::Read;
use std::process::Command;

use common::have;
use ttarchive::codecs::lzip;
use ttarchive::{Archive, ArchiveType, Error, Level};

const TRAILER: usize = 20;

fn member(data: &[u8]) -> Vec<u8> { lzip::compress_at(data, 16, Level::Default).unwrap() }

fn streamed(packed: &[u8], step: usize) -> ttarchive::Result<Vec<u8>> {
    let mut reader = lzip::Reader::new(packed);
    let mut out = Vec::new();
    let mut piece = vec![0u8; step];
    loop {
        match reader.read(&mut piece)? {
            0 => return Ok(out),
            n => out.extend_from_slice(&piece[..n]),
        }
    }
}

/// Runs both ways of decoding and requires them to agree, then hands back
/// what they said.
fn decoded(what: &str, packed: &[u8]) -> ttarchive::Result<Vec<u8>> {
    let one_shot = lzip::decompress(packed, 0);
    let reader = streamed(packed, 97);
    match (&one_shot, &reader) {
        (Ok(a), Ok(b)) => assert!(a == b, "{what}: the one shot and the reader decoded different bytes"),
        (Err(_), Err(_)) => {}
        _ => panic!("{what}: the one shot said {:?} and the reader {:?}", one_shot.as_ref().map(Vec::len), reader.as_ref().map(Vec::len)),
    }
    one_shot
}

#[test]
fn an_lzip_trailer_must_record_the_length_of_its_own_member() {
    let data = common::compressible(50_000);
    let good = member(&data);
    assert!(decoded("an untouched member", &good).unwrap() == data);

    let at = good.len() - 8;
    assert_eq!(u64::from_le_bytes(good[at..].try_into().unwrap()), good.len() as u64, "our writer records the member's true length");

    for wrong in [good.len() as u64 - 1, good.len() as u64 + 1, 0, u64::MAX] {
        let mut bent = good.clone();
        bent[at..].copy_from_slice(&wrong.to_le_bytes());

        match decoded("a wrong member size", &bent) {
            Err(Error::Malformed { detail, .. }) => assert!(detail.contains("its trailer records"), "{detail}"),
            other => panic!("a member size of {wrong} should be refused, got {:?}", other.map(|out| out.len())),
        }
    }
}

#[test]
fn an_lzip_trailer_is_still_held_to_its_checksum_and_data_size() {
    let data = common::compressible(50_000);
    let good = member(&data);
    let trailer = good.len() - TRAILER;

    let mut crc = good.clone();
    crc[trailer] ^= 0x01;
    assert!(matches!(decoded("a wrong CRC", &crc), Err(Error::ChecksumMismatch { .. })));

    let mut size = good.clone();
    size[trailer + 4] ^= 0x01;
    assert!(matches!(decoded("a wrong data size", &size), Err(Error::SizeMismatch { .. })));
}

#[test]
fn concatenated_lzip_members_decode_as_one_stream() {
    let first = common::compressible(30_000);
    let second = common::pseudo_random(20_000, 3);

    let mut packed = member(&first);
    packed.extend_from_slice(&member(&[]));
    packed.extend_from_slice(&member(&second));

    let mut whole = first.clone();
    whole.extend_from_slice(&second);
    assert!(decoded("three members", &packed).unwrap() == whole);
}

#[test]
fn bytes_after_the_last_lzip_member_are_ignored() {
    let data = common::compressible(30_000);
    let good = member(&data);

    let tails: [(&str, Vec<u8>); 7] = [("one byte", vec![b'X']), ("a line of text", b"this is not lzip\n".to_vec()), ("tar-style zero padding", vec![0u8; 1_536]), ("five zero bytes", vec![0u8; 5]), ("a single magic letter in place", b"Lxxxxxxx".to_vec()), ("a gzip header", vec![0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00]), ("noise", common::pseudo_random(4_000, 77).into_iter().map(|b| b | 0x80).collect())];

    for (what, tail) in tails {
        let mut packed = good.clone();
        packed.extend_from_slice(&tail);
        let back = decoded(what, &packed).unwrap_or_else(|e| panic!("{what} after the member: {e}"));
        assert!(back == data, "{what} after the member changed what was decoded");
    }
}

#[test]
fn a_damaged_lzip_header_after_a_member_is_an_error_and_not_trailing_data() {
    let data = common::compressible(30_000);
    let good = member(&data);

    let tails: [(&str, &[u8]); 6] = [("a header with one wrong letter", b"LZIQ\x01\x0C and more"), ("a header with two wrong letters", b"LxIx\x01\x0C and more"), ("a header cut after three letters", b"LZI"), ("a header cut after one letter", b"L"), ("a whole magic with nothing after it", b"LZIP"), ("a header naming another version", b"LZIP\x02\x0C and more")];

    for (what, tail) in tails {
        let mut packed = good.clone();
        packed.extend_from_slice(tail);
        assert!(decoded(what, &packed).is_err(), "{what} was taken for trailing data");
    }
}

#[test]
fn the_first_lzip_member_has_to_be_there() {
    let good = member(&common::compressible(1_000));

    let mut led = vec![0u8; 6];
    led.extend_from_slice(&good);

    for (what, bytes) in [("nothing at all", Vec::new()), ("six zero bytes", vec![0u8; 6]), ("zeros ahead of the member", led), ("half a header", good[..3].to_vec()), ("text", b"plain text, not lzip".to_vec())] {
        assert!(decoded(what, &bytes).is_err(), "{what} was accepted as an lzip stream");
    }
}

#[test]
fn an_lzip_member_cut_anywhere_is_refused() {
    let good = member(&common::compressible(3_000));

    for len in 0..good.len() {
        assert!(decoded("a cut member", &good[..len]).is_err(), "the first {len} of {} bytes passed for a whole member", good.len());
    }
}

#[test]
fn a_failed_lzip_reader_stays_failed() {
    let good = member(&common::compressible(100_000));
    let mut reader = lzip::Reader::new(&good[..good.len() - 30]);

    let mut sink = Vec::new();
    assert!(reader.read_to_end(&mut sink).is_err());

    let mut more = [0u8; 64];
    assert!(reader.read(&mut more).is_err(), "a reader that reported an error should not go on to report a clean end");
}

#[test]
fn an_lzip_reader_can_be_told_how_large_a_dictionary_to_accept() {
    let data = common::compressible(10_000);
    let mut packed = member(&data);
    packed[5] = 26;

    let mut out = Vec::new();
    lzip::Reader::new(packed.as_slice()).limit_dictionary(1 << 26).read_to_end(&mut out).expect("a 64 MiB dictionary is within a 64 MiB limit");
    assert!(out == data);

    let error = lzip::Reader::new(packed.as_slice()).limit_dictionary((1 << 26) - 1).read_to_end(&mut Vec::new()).expect_err("a 64 MiB dictionary is past the limit");
    assert!(error.to_string().contains("over the limit of 67108863"), "{error}");
}

#[test]
fn an_lzip_dictionary_smaller_than_the_format_allows_is_refused() {
    let data = common::compressible(2_000);
    let mut packed = member(&data);

    packed[5] = 12;
    assert!(decoded("the smallest dictionary, 4 KiB", &packed).unwrap() == data);

    packed[5] = 13 | (7 << 5);
    assert!(decoded("8 KiB less seven sixteenths", &packed).unwrap() == data);

    for wedges in 1..=7u8 {
        packed[5] = 12 | (wedges << 5);
        let error = decoded("4 KiB with wedges taken off", &packed).expect_err("nothing below 4 KiB is a dictionary size");
        assert!(error.to_string().contains("below the 4096"), "{error}");
    }
}

#[test]
fn a_tar_lz_with_bytes_after_it_lists_and_extracts_alike() {
    let dir = common::TempDir::new("lz-trailing");
    dir.write("tree/a.txt", common::compressible(40_000));
    dir.write("tree/sub/b.bin", common::pseudo_random(9_000, 5));

    let packed = dir.join("t.tar.lz");
    Archive::new(&packed).set_type(ArchiveType::TarLz).create_from([dir.join("tree")]).unwrap();

    let mut bytes = std::fs::read(&packed).unwrap();
    bytes.extend_from_slice(b"\nappended by a mirror that signs its downloads\n");
    let tailed = dir.write("tailed.tar.lz", &bytes);

    let listed = Archive::new(&tailed).entries().expect("listing");
    assert!(listed.iter().any(|entry| entry.name.ends_with("sub/b.bin")), "{:?}", listed.iter().map(|e| &e.name).collect::<Vec<_>>());

    let dest = dir.join("out");
    Archive::new(&tailed).extract_to(&dest).expect("extraction should ignore the trailing bytes as listing does");
    assert_eq!(common::snapshot(&dest.join("tree")), common::snapshot(&dir.join("tree")));
}

#[test]
fn xz_reading_lzip_agrees_with_us_on_members_and_trailing_data() {
    if !have("xz") {
        return common::skip("xz");
    }

    let dir = common::TempDir::new("lz-xz");
    let probe = dir.write("probe.lz", member(b"probe"));
    if !Command::new(common::resolve("xz")).args(["--format=lzip", "-t", "-q"]).arg(&probe).output().is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: this xz does not read lzip");
        return;
    }

    let first = common::compressible(60_000);
    let second = common::pseudo_random(5_000, 9);
    let mut packed = member(&first);
    packed.extend_from_slice(&member(&second));
    packed.extend_from_slice(b"\0\0\0\0trailing");

    let path = dir.write("two.lz", &packed);
    let out = Command::new(common::resolve("xz")).args(["--format=lzip", "-dc", "-q"]).arg(&path).output().expect("run xz");
    assert!(out.status.success(), "xz refused two members with trailing data: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout == decoded("two members and a tail", &packed).unwrap(), "xz and we decoded different bytes");
}
