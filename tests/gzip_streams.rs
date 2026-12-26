mod common;

use std::io::Read;

use common::{TempDir, compressible};
use ttarchive::Archive;
use ttarchive::codecs::Level;
use ttarchive::codecs::gzip::{self, GzipReader, Member};

fn streamed(packed: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    GzipReader::new(packed).read_to_end(&mut out)?;
    Ok(out)
}

fn with_header_checksum(member: &[u8], damage: bool) -> Vec<u8> {
    assert_eq!(member[3], 0, "the plain member should carry no optional fields");
    let mut header = member[..10].to_vec();
    header[3] = 0x02 | 0x08;
    header.extend_from_slice(b"notes.txt\0");

    let checksum = (ttarchive::utils::crc32::checksum(&header) & 0xffff) as u16 ^ u16::from(damage);
    header.extend_from_slice(&checksum.to_le_bytes());
    header.extend_from_slice(&member[10..]);
    header
}

#[test]
fn bytes_after_the_last_gzip_member_are_passed_over_as_gzip_itself_does() {
    let plain = compressible(100_000);
    let member = gzip::compress(&plain, Level::Default, &Member::default()).unwrap();

    for (label, tail) in [("zero padding", vec![0u8; 700]), ("a short tail", b"sig".to_vec()), ("a long tail", b"-----BEGIN SIGNATURE----- not gzip at all".repeat(40))] {
        let mut packed = member.clone();
        packed.extend_from_slice(&tail);

        assert_eq!(streamed(&packed).unwrap_or_else(|e| panic!("{label}: {e}")), plain, "{label}");
        assert_eq!(gzip::decompress(&packed, 0).unwrap_or_else(|e| panic!("{label}: {e}")), plain, "{label}");
    }

    let mut two = member.clone();
    two.extend_from_slice(&member);
    two.extend_from_slice(b"tail");
    assert_eq!(streamed(&two).unwrap().len(), 2 * plain.len(), "a second member still counts");
}

#[test]
fn a_second_gzip_member_that_starts_properly_and_then_breaks_is_still_an_error() {
    let member = gzip::compress(&compressible(50_000), Level::Default, &Member::default()).unwrap();

    let mut packed = member.clone();
    packed.extend_from_slice(&member[..member.len() / 2]);
    streamed(&packed).expect_err("half a second member was accepted by the streaming reader");
    gzip::decompress(&packed, 0).expect_err("half a second member was accepted");

    streamed(b"not gzip from the first byte").expect_err("a stream with no member at all was accepted");
}

#[test]
fn a_tarball_with_bytes_after_its_gzip_stream_lists_and_extracts_alike() {
    let dir = TempDir::new("gzip-trailing");
    dir.write("src/a.txt", compressible(200_000));
    dir.write("src/b.txt", b"beta");

    let archive = dir.join("a.tar.gz");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();
    let mut bytes = std::fs::read(&archive).unwrap();
    bytes.extend_from_slice(b"appended by some transfer tool\n");
    std::fs::write(&archive, bytes).unwrap();

    let listed = Archive::new(&archive).entries().unwrap();
    let summary = Archive::new(&archive).extract_to(dir.join("out")).unwrap();
    assert_eq!(summary.files, 2);
    assert_eq!(listed.iter().filter(|e| !e.name.ends_with('/')).count(), 2);
    assert_eq!(std::fs::read(dir.join("out/src/b.txt")).unwrap(), b"beta");
}

#[test]
fn the_gzip_header_checksum_is_verified_by_both_readers() {
    let plain = compressible(30_000);
    let member = gzip::compress(&plain, Level::Default, &Member::default()).unwrap();

    let good = with_header_checksum(&member, false);
    assert_eq!(streamed(&good).unwrap(), plain);
    assert_eq!(gzip::decompress(&good, 0).unwrap(), plain);

    let bad = with_header_checksum(&member, true);
    let error = streamed(&bad).expect_err("a header that fails its own checksum was accepted by the streaming reader");
    assert!(error.to_string().contains("header crc"), "{error}");
    gzip::decompress(&bad, 0).expect_err("a header that fails its own checksum was accepted");
}

#[test]
fn an_empty_gzip_extra_field_is_read_rather_than_reported_as_cut_short() {
    let plain = b"small".to_vec();
    let member = gzip::compress(&plain, Level::Default, &Member::default()).unwrap();

    let mut packed = member[..10].to_vec();
    packed[3] = 0x04;
    packed.extend_from_slice(&[0, 0]);
    packed.extend_from_slice(&member[10..]);

    assert_eq!(streamed(&packed).unwrap(), plain);
    assert_eq!(gzip::decompress(&packed, 0).unwrap(), plain);
}

#[test]
fn refuses_an_extra_field_longer_than_the_header_can_record() {
    let data = b"payload".to_vec();
    let member = Member { extra: Some(vec![0x41; 70_000]), ..Member::default() };
    let err = gzip::compress(&data, Level::Default, &member).expect_err("an extra field of 70,000 bytes cannot be recorded");
    assert!(matches!(err, ttarchive::Error::Unsupported(_)), "got {err:?}");

    let member = Member { extra: Some(vec![0x41; u16::MAX as usize]), ..Member::default() };
    let packed = gzip::compress(&data, Level::Default, &member).expect("65,535 bytes still fit");
    assert_eq!(gzip::decompress(&packed, data.len()).expect("round trip"), data);
}

#[test]
fn refuses_a_name_or_comment_holding_a_zero_byte() {
    let data = b"payload".to_vec();

    let member = Member { name: Some(b"inner\0outer".to_vec()), ..Member::default() };
    let err = gzip::compress(&data, Level::Default, &member).expect_err("a zero byte ends the name");
    assert!(matches!(err, ttarchive::Error::Unsupported(_)), "got {err:?}");

    let member = Member { comment: Some(b"inner\0outer".to_vec()), ..Member::default() };
    let err = gzip::compress(&data, Level::Default, &member).expect_err("a zero byte ends the comment");
    assert!(matches!(err, ttarchive::Error::Unsupported(_)), "got {err:?}");

    let member = Member { name: Some(b"plain.txt".to_vec()), comment: Some(b"a comment".to_vec()), ..Member::default() };
    let packed = gzip::compress(&data, Level::Default, &member).expect("clean name and comment");
    assert_eq!(gzip::decompress(&packed, data.len()).expect("round trip"), data);
}
